package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// Resolver 递归解析器 / 上游转发器
type Resolver struct {
	rt         *Runtime
	httpMu     sync.Mutex
	httpClis   map[string]*http.Client // DoH 上游连接池
}

func NewResolver(rt *Runtime) *Resolver {
	return &Resolver{rt: rt, httpClis: map[string]*http.Client{}}
}

// Resolve 解析请求，返回 (应答, 来源描述, 错误)
func (r *Resolver) Resolve(ctx context.Context, req *dns.Msg) (*dns.Msg, string, error) {
	cfg := r.rt.Config()
	if cfg.Mode == "recursive" {
		return r.resolveRecursive(ctx, req)
	}
	return r.resolveForward(ctx, cfg, req)
}

/* ---------------- 转发模式 ---------------- */

func (r *Resolver) resolveForward(ctx context.Context, cfg *Config, req *dns.Msg) (*dns.Msg, string, error) {
	q := req.Copy()
	q.RecursionDesired = true
	if q.IsEdns0() == nil {
		q.SetEdns0(1232, false)
	}
	var lastErr error = fmt.Errorf("无可用上游")
	for _, up := range cfg.Upstreams {
		timeout := time.Duration(cfg.TimeoutSec) * time.Second
		resp, err := r.exchangeUpstream(ctx, up, q, timeout)
		if err != nil {
			lastErr = err
			continue
		}
		if resp == nil || !resp.Response {
			lastErr = fmt.Errorf("上游 %s://%s 返回无效应答", up.Protocol, up.Address)
			continue
		}
		return resp, fmt.Sprintf("forward:%s://%s", up.Protocol, up.Address), nil
	}
	return nil, "", fmt.Errorf("所有上游均失败: %w", lastErr)
}

func (r *Resolver) exchangeUpstream(ctx context.Context, up Upstream, req *dns.Msg, timeout time.Duration) (*dns.Msg, error) {
	switch up.Protocol {
	case "udp", "tcp":
		c := &dns.Client{Net: up.Protocol, Timeout: timeout, UDPSize: 1232}
		resp, _, err := c.ExchangeContext(ctx, req, up.Address)
		if err == nil && up.Protocol == "udp" && resp != nil && resp.Truncated {
			// 应答被截断，改用 TCP 重试
			c2 := &dns.Client{Net: "tcp", Timeout: timeout}
			resp, _, err = c2.ExchangeContext(ctx, req, up.Address)
		}
		return resp, err
	case "dot":
		tlsCfg := &tls.Config{ServerName: up.TLSServerName, InsecureSkipVerify: up.Insecure, MinVersion: tls.VersionTLS12}
		if tlsCfg.ServerName == "" {
			if host, _, err := net.SplitHostPort(up.Address); err == nil {
				tlsCfg.ServerName = host
			}
		}
		c := &dns.Client{Net: "tcp-tls", Timeout: timeout, TLSConfig: tlsCfg}
		resp, _, err := c.ExchangeContext(ctx, req, up.Address)
		return resp, err
	case "doh":
		return r.exchangeDoH(ctx, up, req)
	}
	return nil, fmt.Errorf("未知上游协议: %s", up.Protocol)
}

func (r *Resolver) dohClient(up Upstream) *http.Client {
	key := up.Address + "|" + fmt.Sprint(up.Insecure) + "|" + up.TLSServerName
	r.httpMu.Lock()
	defer r.httpMu.Unlock()
	if c, ok := r.httpClis[key]; ok {
		return c
	}
	tlsCfg := &tls.Config{InsecureSkipVerify: up.Insecure, MinVersion: tls.VersionTLS12}
	if up.TLSServerName != "" {
		tlsCfg.ServerName = up.TLSServerName
	}
	c := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig:     tlsCfg,
			MaxIdleConns:        32,
			MaxIdleConnsPerHost: 8,
			IdleConnTimeout:     90 * time.Second,
			ForceAttemptHTTP2:   true,
		},
	}
	r.httpClis[key] = c
	return c
}

func (r *Resolver) exchangeDoH(ctx context.Context, up Upstream, req *dns.Msg) (*dns.Msg, error) {
	raw := up.Address
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	if u, err := url.Parse(raw); err == nil && u.Path == "" {
		u.Path = "/dns-query"
		raw = u.String()
	}
	payload, err := req.Pack()
	if err != nil {
		return nil, err
	}
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, raw, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	hreq.Header.Set("Content-Type", "application/dns-message")
	hreq.Header.Set("Accept", "application/dns-message")
	hresp, err := r.dohClient(up).Do(hreq)
	if err != nil {
		return nil, err
	}
	defer hresp.Body.Close()
	if hresp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("DoH 上游 HTTP %d", hresp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(hresp.Body, 64<<10))
	if err != nil {
		return nil, err
	}
	m := new(dns.Msg)
	if err := m.Unpack(body); err != nil {
		return nil, fmt.Errorf("DoH 应答解析失败: %w", err)
	}
	return m, nil
}

/* ---------------- 递归模式 ---------------- */

// 13 台根服务器
var rootServers = []string{
	"198.41.0.4:53", "199.9.14.201:53", "192.33.4.12:53", "199.7.91.13:53",
	"192.203.230.10:53", "192.5.5.241:53", "192.112.36.4:53", "198.97.190.53:53",
	"192.36.148.17:53", "192.58.128.30:53", "193.0.14.129:53", "199.7.83.42:53",
	"202.12.27.33:53",
}

func (r *Resolver) resolveRecursive(ctx context.Context, req *dns.Msg) (*dns.Msg, string, error) {
	q := req.Question[0]
	qname := strings.ToLower(dns.Fqdn(q.Name))
	answers, rcode, err := r.iterate(ctx, qname, q.Qtype, 0, map[string]bool{})
	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.RecursionAvailable = true
	resp.Rcode = dns.RcodeSuccess
	if err != nil {
		resp.Rcode = dns.RcodeServerFailure
		return resp, "recursive", err
	}
	resp.Rcode = rcode
	resp.Answer = answers
	return resp, "recursive", nil
}

// iterate 从根服务器开始迭代解析
func (r *Resolver) iterate(ctx context.Context, qname string, qtype uint16, depth int, visiting map[string]bool) ([]dns.RR, int, error) {
	if depth > 12 {
		return nil, dns.RcodeServerFailure, fmt.Errorf("递归深度超限: %s", qname)
	}
	key := strings.ToLower(qname) + "|" + fmt.Sprint(qtype)
	if visiting[key] {
		return nil, dns.RcodeSuccess, fmt.Errorf("检测到解析环路: %s", qname)
	}
	visiting[key] = true

	cfg := r.rt.Config()
	timeout := time.Duration(cfg.TimeoutSec) * time.Second
	servers := append([]string(nil), rootServers...)

	for hop := 0; hop < 32; hop++ {
		resp, err := r.queryAny(ctx, servers, qname, qtype, timeout)
		if err != nil {
			return nil, dns.RcodeServerFailure, err
		}

		// 1) CNAME 处理
		if qtype != dns.TypeCNAME {
			var cnameRRs []dns.RR
			target := ""
			for _, rr := range resp.Answer {
				if c, ok := rr.(*dns.CNAME); ok && strings.EqualFold(c.Hdr.Name, qname) {
					cnameRRs = append(cnameRRs, rr)
					target = c.Target
				}
			}
			if target != "" {
				if hasRRType(resp.Answer, target, qtype) {
					// 服务器已同时返回最终记录
					return resp.Answer, resp.Rcode, nil
				}
				sub, rcode2, err2 := r.iterate(ctx, strings.ToLower(target), qtype, depth+1, visiting)
				return append(cnameRRs, sub...), rcode2, err2
			}
		}

		// 2) 命中答案或 NXDOMAIN
		if resp.Rcode == dns.RcodeNameError || len(resp.Answer) > 0 {
			return resp.Answer, resp.Rcode, nil
		}

		// 3) referral：从 Authority 段取 NS，继续下探
		var nsNames []string
		for _, rr := range resp.Ns {
			if ns, ok := rr.(*dns.NS); ok {
				nsNames = append(nsNames, ns.Ns)
			}
		}
		if len(nsNames) == 0 {
			// 无答案也无 referral（NODATA 等）
			return resp.Answer, resp.Rcode, nil
		}
		glue := map[string][]string{}
		for _, rr := range resp.Extra {
			switch v := rr.(type) {
			case *dns.A:
				glue[strings.ToLower(v.Hdr.Name)] = append(glue[strings.ToLower(v.Hdr.Name)], v.A.String()+":53")
			case *dns.AAAA:
				glue[strings.ToLower(v.Hdr.Name)] = append(glue[strings.ToLower(v.Hdr.Name)], v.AAAA.String()+":53")
			}
		}
		var next []string
		for _, name := range nsNames {
			ips := glue[strings.ToLower(name)]
			if len(ips) > 0 {
				next = append(next, ips...)
				continue
			}
			// 无 glue 记录时递归解析 NS 域名
			sub, _, err := r.iterate(ctx, strings.ToLower(name), dns.TypeA, depth+1, visiting)
			if err != nil {
				continue
			}
			for _, rr := range sub {
				if a, ok := rr.(*dns.A); ok {
					next = append(next, a.A.String()+":53")
				}
			}
		}
		if len(next) == 0 {
			return nil, dns.RcodeServerFailure, fmt.Errorf("无法获取 NS 服务器地址: %v", nsNames)
		}
		servers = next
	}
	return nil, dns.RcodeServerFailure, fmt.Errorf("referral 次数超限: %s", qname)
}

func hasRRType(rrs []dns.RR, name string, qtype uint16) bool {
	for _, rr := range rrs {
		h := rr.Header()
		if h.Rrtype == qtype && strings.EqualFold(h.Name, name) {
			return true
		}
	}
	return false
}

// queryAny 随机挑选服务器查询（最多尝试 3 台），UDP 截断自动升级 TCP
func (r *Resolver) queryAny(ctx context.Context, servers []string, qname string, qtype uint16, timeout time.Duration) (*dns.Msg, error) {
	var lastErr error
	tries := 0
	for _, i := range rand.Perm(len(servers)) {
		if tries >= 3 {
			break
		}
		tries++
		m := new(dns.Msg)
		m.SetQuestion(qname, qtype)
		m.RecursionDesired = false
		m.SetEdns0(1232, false)
		c := &dns.Client{Net: "udp", Timeout: timeout, UDPSize: 1232}
		resp, _, err := c.ExchangeContext(ctx, m, servers[i])
		if err != nil {
			lastErr = err
			continue
		}
		if resp.Truncated {
			c2 := &dns.Client{Net: "tcp", Timeout: timeout}
			if resp2, _, err2 := c2.ExchangeContext(ctx, m, servers[i]); err2 == nil && resp2 != nil {
				return resp2, nil
			}
		}
		return resp, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("无可用服务器")
	}
	return nil, lastErr
}
