package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// 内置网段来自 https://www.cloudflare.com/ips-v4 与 ips-v6（2026-12-08）。
// 功能开启后会直连 Cloudflare 定期刷新，刷新失败时继续使用这份列表。
const builtinCfCIDRs = `
173.245.48.0/20
103.21.244.0/22
103.22.200.0/22
103.31.4.0/22
141.101.64.0/18
108.162.192.0/18
190.93.240.0/20
188.114.96.0/20
197.234.240.0/22
198.41.128.0/17
162.158.0.0/15
104.16.0.0/13
104.24.0.0/14
172.64.0.0/13
131.0.72.0/22
2400:cb00::/32
2606:4700::/32
2803:f800::/32
2405:b500::/32
2405:8100::/32
2a06:98c0::/29
2c0f:f248::/32
`

const cfECHName = "cloudflare-ech.com."

// CfECH 维护 Cloudflare 网段和当前 ECH 配置，并在应答里补上缺失的 ech 参数。
type CfECH struct {
	rt *Runtime

	mu         sync.RWMutex
	ech        []byte
	freshUntil time.Time
	validUntil time.Time
	nets       []*net.IPNet
	netsFresh  time.Time

	echMu        sync.Mutex
	netsMu       sync.Mutex
	lastFetchErr string
	retryAfter   time.Time
}

func NewCfECH(rt *Runtime) *CfECH {
	return &CfECH{rt: rt, nets: parseCIDRs(builtinCfCIDRs)}
}

// Maintain 在功能开启时刷新 ECH 配置和 Cloudflare 网段。功能关闭时不访问外网。
func (c *CfECH) Maintain() {
	if c == nil {
		return
	}
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		if c.rt != nil && c.rt.Config().Security.ForceCfECH {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			c.refreshECH(ctx)
			c.refreshNets(ctx)
			cancel()
		}
		<-ticker.C
	}
}

type addrLookup func(ctx context.Context, name string, qtype uint16) *dns.Msg

// Apply 判断本次应答是否属于 Cloudflare CDN 上的网站，缺 ECH 时补上。
// HTTPS 查询写在应答段；A / AAAA / CNAME 写在附加段。
func (c *CfECH) Apply(ctx context.Context, req, resp *dns.Msg, lookup addrLookup) (*dns.Msg, bool) {
	if c == nil || req == nil || len(req.Question) == 0 {
		return resp, false
	}
	q := req.Question[0]
	if q.Qclass != dns.ClassINET {
		return resp, false
	}
	if resp != nil && resp.Rcode == dns.RcodeNameError {
		return resp, false
	}
	info := c.inspect(resp)
	if q.Qtype == dns.TypeHTTPS && !info.decisive() && lookup != nil {
		info = c.classifyByLookup(ctx, q.Name, info, lookup)
	}
	if !info.OnCF || info.Missing {
		return resp, false
	}
	if (resp == nil || resp.Rcode != dns.RcodeSuccess) && q.Qtype != dns.TypeHTTPS {
		return resp, false
	}
	ech := c.getECH(ctx)
	if len(ech) < 4 {
		return resp, false
	}
	return attachECH(req, resp, ech, info)
}

func (c *CfECH) classifyByLookup(ctx context.Context, name string, base cfInfo, lookup addrLookup) cfInfo {
	info := base
	sawNX := 0
	sawResp := 0
	for _, qt := range []uint16{dns.TypeA, dns.TypeAAAA} {
		msg := lookup(ctx, name, qt)
		if msg == nil {
			continue
		}
		sawResp++
		if msg.Rcode == dns.RcodeNameError {
			sawNX++
			continue
		}
		if msg.Rcode != dns.RcodeSuccess {
			continue
		}
		info.merge(c.inspect(msg))
		if info.decisive() {
			continue
		}
		tgt := cnameOf(msg, name)
		if tgt == "" || strings.EqualFold(dns.Fqdn(tgt), dns.Fqdn(name)) {
			continue
		}
		if isCloudflareHost(tgt) {
			info.OnCF = true
			info.addName(tgt)
		}
		for _, qt2 := range []uint16{dns.TypeA, dns.TypeAAAA} {
			msg2 := lookup(ctx, tgt, qt2)
			if msg2 != nil && msg2.Rcode == dns.RcodeSuccess {
				info.merge(c.inspect(msg2))
			}
		}
	}
	if sawResp > 0 && sawNX == sawResp && !info.OnCF {
		info.Missing = true
	}
	if info.OnCF && len(info.Names) == 0 && !info.Missing {
		info.addName(name)
	}
	return info
}

type cfInfo struct {
	OnCF    bool
	Missing bool
	SawIP   bool
	Names   []string
	V4      []net.IP
	V6      []net.IP
	TTL     uint32
}

func (info cfInfo) decisive() bool {
	return info.OnCF || info.SawIP
}

func (info *cfInfo) addName(name string) {
	n := normName(name)
	if n == "." || n == "" {
		return
	}
	for _, e := range info.Names {
		if e == n {
			return
		}
	}
	info.Names = append(info.Names, n)
}

func (info *cfInfo) hasName(name string) bool {
	n := normName(name)
	for _, e := range info.Names {
		if e == n {
			return true
		}
	}
	return false
}

func (info *cfInfo) merge(o cfInfo) {
	if o.OnCF {
		info.OnCF = true
	}
	if o.SawIP {
		info.SawIP = true
	}
	for _, n := range o.Names {
		info.addName(n)
	}
	info.V4 = append(info.V4, o.V4...)
	info.V4 = dedupIPs(info.V4, true)
	info.V6 = append(info.V6, o.V6...)
	info.V6 = dedupIPs(info.V6, false)
	if o.TTL > 0 && (info.TTL == 0 || o.TTL < info.TTL) {
		info.TTL = o.TTL
	}
}

func (info *cfInfo) note(ip net.IP, v4 bool, owner string, ttl uint32, hit bool) {
	if ip == nil {
		return
	}
	info.SawIP = true
	if !hit {
		return
	}
	info.OnCF = true
	info.addName(owner)
	if ttl > 0 && (info.TTL == 0 || ttl < info.TTL) {
		info.TTL = ttl
	}
	if v4 {
		info.V4 = addIP(info.V4, ip, true)
	} else {
		info.V6 = addIP(info.V6, ip, false)
	}
}

func (c *CfECH) inspect(msg *dns.Msg) cfInfo {
	var info cfInfo
	if msg == nil {
		return info
	}
	walk := func(rr dns.RR) {
		switch v := rr.(type) {
		case *dns.A:
			info.note(v.A, true, v.Hdr.Name, v.Hdr.Ttl, c.contains(v.A))
		case *dns.AAAA:
			info.note(v.AAAA, false, v.Hdr.Name, v.Hdr.Ttl, c.contains(v.AAAA))
		case *dns.CNAME:
			if isCloudflareHost(v.Target) {
				info.OnCF = true
				info.addName(v.Target)
				if v.Hdr.Ttl > 0 && (info.TTL == 0 || v.Hdr.Ttl < info.TTL) {
					info.TTL = v.Hdr.Ttl
				}
			}
		case *dns.HTTPS:
			if v.Priority == 0 && isCloudflareHost(v.Target) {
				info.OnCF = true
				info.addName(v.Target)
			}
			for _, kv := range v.Value {
				switch h := kv.(type) {
				case *dns.SVCBIPv4Hint:
					for _, ip := range h.Hint {
						info.note(ip, true, v.Hdr.Name, v.Hdr.Ttl, c.contains(ip))
					}
				case *dns.SVCBIPv6Hint:
					for _, ip := range h.Hint {
						info.note(ip, false, v.Hdr.Name, v.Hdr.Ttl, c.contains(ip))
					}
				}
			}
		}
	}
	for _, rr := range msg.Answer {
		walk(rr)
	}
	for _, rr := range msg.Extra {
		walk(rr)
	}
	return info
}

func attachECH(req, resp *dns.Msg, ech []byte, info cfInfo) (*dns.Msg, bool) {
	q := req.Question[0]
	if len(info.Names) == 0 {
		info.addName(q.Name)
	}
	var out *dns.Msg
	if resp == nil || resp.Rcode != dns.RcodeSuccess {
		out = new(dns.Msg)
		out.SetReply(req)
		out.RecursionAvailable = true
		out.Compress = true
	} else {
		out = resp.Copy()
		out.Compress = true
	}
	changed := false
	have := map[string]bool{}
	patch := func(rrs []dns.RR) []dns.RR {
		for i, rr := range rrs {
			h, ok := rr.(*dns.HTTPS)
			if !ok || h.Priority == 0 || !info.hasName(h.Hdr.Name) {
				continue
			}
			if httpsHasECH(h) {
				have[normName(h.Hdr.Name)] = true
				continue
			}
			rrs[i] = httpsWithECH(h, ech)
			have[normName(h.Hdr.Name)] = true
			changed = true
		}
		return rrs
	}
	out.Answer = patch(out.Answer)
	out.Extra = patch(out.Extra)

	cnameQ := hasCNAME(out.Answer, q.Name)
	ttl := info.TTL
	if ttl == 0 {
		ttl = 300
	}
	for _, name := range info.Names {
		if have[normName(name)] {
			continue
		}
		rr := newCFHTTPS(name, ttl, ech, info.V4, info.V6)
		if q.Qtype == dns.TypeHTTPS && strings.EqualFold(dns.Fqdn(name), q.Name) && !cnameQ {
			if len(out.Answer) == 0 {
				out.Ns = nil
			}
			out.Answer = append(out.Answer, rr)
		} else {
			out.Extra = append(out.Extra, rr)
		}
		changed = true
	}
	if !changed {
		return resp, false
	}
	return out, true
}

func httpsHasECH(h *dns.HTTPS) bool {
	for _, kv := range h.Value {
		if e, ok := kv.(*dns.SVCBECHConfig); ok && len(e.ECH) > 0 {
			return true
		}
	}
	return false
}

func httpsWithECH(h *dns.HTTPS, ech []byte) *dns.HTTPS {
	cp := *h
	cp.Value = make([]dns.SVCBKeyValue, 0, len(h.Value)+1)
	for _, kv := range h.Value {
		if kv.Key() == dns.SVCB_ECHCONFIG {
			continue
		}
		cp.Value = append(cp.Value, kv)
	}
	cp.Value = append(cp.Value, &dns.SVCBECHConfig{ECH: bytes.Clone(ech)})
	sort.Slice(cp.Value, func(i, j int) bool { return cp.Value[i].Key() < cp.Value[j].Key() })
	return &cp
}

func newCFHTTPS(name string, ttl uint32, ech []byte, v4, v6 []net.IP) *dns.HTTPS {
	if ttl < 60 {
		ttl = 60
	}
	if ttl > 3600 {
		ttl = 3600
	}
	vals := []dns.SVCBKeyValue{
		&dns.SVCBAlpn{Alpn: []string{"h3", "h2"}},
		&dns.SVCBECHConfig{ECH: bytes.Clone(ech)},
	}
	if len(v4) > 0 {
		vals = append(vals, &dns.SVCBIPv4Hint{Hint: v4})
	}
	if len(v6) > 0 {
		vals = append(vals, &dns.SVCBIPv6Hint{Hint: v6})
	}
	sort.Slice(vals, func(i, j int) bool { return vals[i].Key() < vals[j].Key() })
	return &dns.HTTPS{SVCB: dns.SVCB{
		Hdr: dns.RR_Header{
			Name:   dns.Fqdn(name),
			Rrtype: dns.TypeHTTPS,
			Class:  dns.ClassINET,
			Ttl:    ttl,
		},
		Priority: 1,
		Target:   ".",
		Value:    vals,
	}}
}

func hasCNAME(rrs []dns.RR, name string) bool {
	want := dns.Fqdn(name)
	for _, rr := range rrs {
		if cn, ok := rr.(*dns.CNAME); ok && strings.EqualFold(cn.Hdr.Name, want) {
			return true
		}
	}
	return false
}

func cnameOf(msg *dns.Msg, name string) string {
	if msg == nil {
		return ""
	}
	want := dns.Fqdn(name)
	for _, rr := range msg.Answer {
		if cn, ok := rr.(*dns.CNAME); ok && strings.EqualFold(cn.Hdr.Name, want) {
			return cn.Target
		}
	}
	return ""
}

func normName(name string) string {
	return strings.ToLower(dns.Fqdn(name))
}

func isCloudflareHost(name string) bool {
	n := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	if n == "" || n == "*" {
		return false
	}
	switch {
	case n == "cloudflare.com" || n == "cloudflare.net" || n == "cloudflare-ech.com":
		return true
	case strings.HasSuffix(n, ".cloudflare.com"),
		strings.HasSuffix(n, ".cloudflare.net"),
		strings.HasSuffix(n, ".cloudflare-ech.com"):
		return true
	default:
		return false
	}
}

func addIP(dst []net.IP, ip net.IP, v4 bool) []net.IP {
	if v4 {
		ip = ip.To4()
		if ip == nil {
			return dst
		}
	} else if ip.To4() != nil || len(ip) != net.IPv6len {
		if ip.To4() != nil {
			return dst
		}
		ip = ip.To16()
		if ip == nil || len(ip) != net.IPv6len {
			return dst
		}
	}
	return dedupIPs(append(dst, ip), v4)
}

func dedupIPs(ips []net.IP, v4 bool) []net.IP {
	out := make([]net.IP, 0, len(ips))
	for _, ip := range ips {
		if v4 {
			ip = ip.To4()
		}
		if ip == nil {
			continue
		}
		dup := false
		for _, e := range out {
			if e.Equal(ip) {
				dup = true
				break
			}
		}
		if dup {
			continue
		}
		out = append(out, ip)
		if len(out) >= 4 {
			break
		}
	}
	return out
}

func (c *CfECH) contains(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	c.mu.RLock()
	nets := c.nets
	c.mu.RUnlock()
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func (c *CfECH) seedECH(b []byte) {
	c.mu.Lock()
	c.ech = bytes.Clone(b)
	c.freshUntil = time.Now().Add(time.Hour)
	c.validUntil = c.freshUntil
	c.mu.Unlock()
}

func (c *CfECH) getECH(ctx context.Context) []byte {
	if raw, fresh := c.snapshotECH(); fresh {
		return raw
	}
	c.refreshECH(ctx)
	raw, _ := c.snapshotECH()
	return raw
}

func (c *CfECH) snapshotECH() ([]byte, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	now := time.Now()
	if len(c.ech) == 0 || now.After(c.validUntil) {
		return nil, false
	}
	return bytes.Clone(c.ech), now.Before(c.freshUntil)
}

func (c *CfECH) refreshECH(ctx context.Context) {
	c.echMu.Lock()
	defer c.echMu.Unlock()
	if _, fresh := c.snapshotECH(); fresh {
		return
	}
	c.mu.RLock()
	wait := time.Now().Before(c.retryAfter)
	c.mu.RUnlock()
	if wait {
		return
	}
	msg := new(dns.Msg)
	msg.SetQuestion(cfECHName, dns.TypeHTTPS)
	msg.SetEdns0(1232, false)
	resp, err := exchangeDirect(ctx, msg)
	if err != nil {
		c.noteFetchErr(err)
		return
	}
	ech, ttl := echFrom(resp)
	if len(ech) < 4 {
		c.noteFetchErr(fmt.Errorf("cloudflare-ech.com 没有可用的 ech 参数"))
		return
	}
	d := clampTTL(ttl)
	c.mu.Lock()
	changed := !bytes.Equal(c.ech, ech)
	c.ech = ech
	c.freshUntil = time.Now().Add(d)
	c.validUntil = time.Now().Add(24 * time.Hour)
	c.retryAfter = time.Time{}
	c.mu.Unlock()
	c.lastFetchErr = ""
	if changed {
		log.Printf("[cf-ech] 已更新 ECH 配置（%d 字节，缓存 %s）", len(ech), d)
	}
}

func (c *CfECH) noteFetchErr(err error) {
	c.mu.Lock()
	c.retryAfter = time.Now().Add(time.Minute)
	if len(c.ech) > 0 {
		c.freshUntil = time.Now().Add(time.Minute)
	}
	c.mu.Unlock()
	msg := err.Error()
	if msg == c.lastFetchErr {
		return
	}
	c.lastFetchErr = msg
	log.Printf("[cf-ech] 获取 ECH 配置失败: %v", err)
}

func (c *CfECH) refreshNets(ctx context.Context) {
	c.netsMu.Lock()
	defer c.netsMu.Unlock()
	c.mu.RLock()
	freshUntil := c.netsFresh
	c.mu.RUnlock()
	if time.Now().Before(freshUntil) {
		return
	}
	ips, err := resolveV4Direct(ctx, "www.cloudflare.com.")
	if err != nil || len(ips) == 0 {
		c.postponeNets(30 * time.Minute)
		log.Printf("[cf-ech] 刷新 Cloudflare 网段失败: %v", err)
		return
	}
	v4s, v4err := fetchCIDRs(ctx, ips[0], "/ips-v4", 5)
	v6s, v6err := fetchCIDRs(ctx, ips[0], "/ips-v6", 3)
	if v4err != nil && v6err != nil {
		c.postponeNets(30 * time.Minute)
		log.Printf("[cf-ech] 刷新 Cloudflare 网段失败: v4 %v; v6 %v", v4err, v6err)
		return
	}
	c.mu.Lock()
	if v4err == nil {
		c.nets = replaceFamily(c.nets, v4s, true)
	}
	if v6err == nil {
		c.nets = replaceFamily(c.nets, v6s, false)
	}
	c.netsFresh = time.Now().Add(12 * time.Hour)
	n := len(c.nets)
	c.mu.Unlock()
	log.Printf("[cf-ech] 已刷新 Cloudflare 网段 %d 条", n)
}

func (c *CfECH) postponeNets(d time.Duration) {
	c.mu.Lock()
	c.netsFresh = time.Now().Add(d)
	c.mu.Unlock()
}

func echFrom(msg *dns.Msg) ([]byte, uint32) {
	if msg == nil {
		return nil, 0
	}
	for _, rr := range msg.Answer {
		h, ok := rr.(*dns.HTTPS)
		if !ok || h.Priority == 0 {
			continue
		}
		for _, kv := range h.Value {
			if e, ok := kv.(*dns.SVCBECHConfig); ok && len(e.ECH) >= 4 {
				return bytes.Clone(e.ECH), h.Hdr.Ttl
			}
		}
	}
	return nil, 0
}

func clampTTL(ttl uint32) time.Duration {
	if ttl < 300 {
		ttl = 300
	}
	if ttl > 86400 {
		ttl = 86400
	}
	return time.Duration(ttl) * time.Second
}

func exchangeDirect(ctx context.Context, msg *dns.Msg) (*dns.Msg, error) {
	var last error
	accept := func(resp *dns.Msg, err error) (*dns.Msg, bool) {
		if err != nil {
			last = err
			return nil, false
		}
		if resp == nil {
			last = fmt.Errorf("空应答")
			return nil, false
		}
		if resp.Rcode != dns.RcodeSuccess && resp.Rcode != dns.RcodeNameError {
			last = fmt.Errorf("rcode %s", dns.RcodeToString[resp.Rcode])
			return nil, false
		}
		return resp, true
	}
	for _, ip := range []string{"1.1.1.1", "1.0.0.1"} {
		resp, err := dohPost(ctx, ip, msg)
		if got, ok := accept(resp, err); ok {
			return got, nil
		}
	}
	for _, addr := range []string{"1.1.1.1:53", "1.0.0.1:53"} {
		resp, err := dnsExchange(ctx, addr, msg)
		if got, ok := accept(resp, err); ok {
			return got, nil
		}
	}
	if last == nil {
		last = fmt.Errorf("无有效应答")
	}
	return nil, last
}

func resolveV4Direct(ctx context.Context, name string) ([]string, error) {
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(name), dns.TypeA)
	msg.SetEdns0(1232, false)
	resp, err := exchangeDirect(ctx, msg)
	if err != nil {
		return nil, err
	}
	var ips []string
	for _, rr := range resp.Answer {
		if a, ok := rr.(*dns.A); ok && a.A != nil {
			ips = append(ips, a.A.String())
		}
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("%s 没有 A 记录", name)
	}
	return ips, nil
}

func dohPost(ctx context.Context, ip string, msg *dns.Msg) (*dns.Msg, error) {
	payload, err := msg.Copy().Pack()
	if err != nil {
		return nil, err
	}
	const sni = "cloudflare-dns.com"
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{
		TLSClientConfig:   &tls.Config{ServerName: sni, MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip, "443"))
		},
	}
	cli := &http.Client{Transport: tr, Timeout: 8 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+sni+"/dns-query", bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	hresp, err := cli.Do(req)
	if err != nil {
		return nil, err
	}
	defer hresp.Body.Close()
	if hresp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH HTTP %d", hresp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(hresp.Body, 64<<10))
	if err != nil {
		return nil, err
	}
	out := new(dns.Msg)
	if err := out.Unpack(body); err != nil {
		return nil, err
	}
	return out, nil
}

func dnsExchange(ctx context.Context, addr string, msg *dns.Msg) (*dns.Msg, error) {
	c := &dns.Client{Net: "udp", Timeout: 4 * time.Second, UDPSize: 1232}
	resp, _, err := c.ExchangeContext(ctx, msg.Copy(), addr)
	if err == nil && resp != nil && resp.Truncated {
		c2 := &dns.Client{Net: "tcp", Timeout: 5 * time.Second}
		resp, _, err = c2.ExchangeContext(ctx, msg.Copy(), addr)
	}
	return resp, err
}

func fetchCIDRs(ctx context.Context, ip, path string, minCount int) ([]*net.IPNet, error) {
	body, err := httpGetFixed(ctx, ip, "www.cloudflare.com", path)
	if err != nil {
		return nil, err
	}
	nets := parseCIDRs(string(body))
	if len(nets) < minCount {
		return nil, fmt.Errorf("%s 网段数量异常: %d", path, len(nets))
	}
	return nets, nil
}

func httpGetFixed(ctx context.Context, ip, serverName, path string) ([]byte, error) {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{ServerName: serverName, MinVersion: tls.VersionTLS12},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, "tcp", net.JoinHostPort(ip, "443"))
		},
	}
	cli := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+serverName+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; dns-server/cf-ech)")
	resp, err := cli.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
}

func parseCIDRs(text string) []*net.IPNet {
	var out []*net.IPNet
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" {
			continue
		}
		_, n, err := net.ParseCIDR(line)
		if err != nil || n == nil {
			continue
		}
		out = append(out, n)
	}
	return out
}

func replaceFamily(old, fresh []*net.IPNet, v4 bool) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(old)+len(fresh))
	for _, n := range old {
		if n == nil || n.IP == nil {
			continue
		}
		if (n.IP.To4() != nil) == v4 {
			continue
		}
		out = append(out, n)
	}
	return append(out, fresh...)
}
