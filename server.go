package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

// Stats 运行时统计
type Stats struct {
	Start    time.Time
	Total    atomic.Int64
	CacheHit atomic.Int64
	Fail     atomic.Int64
	Blocked  atomic.Int64 // 已拦截的 ANY 查询数
	UDP      atomic.Int64
	TCP      atomic.Int64
	DoT      atomic.Int64
	DoH      atomic.Int64
	rate     SecRing // 最近 60 秒查询速率
}

// SecRing 60 秒滑动窗口计数环
type SecRing struct {
	mu     sync.Mutex
	cur    int64
	counts [60]int64
}

func (r *SecRing) Inc(now int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if now != r.cur {
		if now-r.cur < 60 {
			for t := r.cur + 1; t <= now; t++ {
				r.counts[t%60] = 0
			}
		} else {
			for i := range r.counts {
				r.counts[i] = 0
			}
		}
		r.cur = now
	}
	r.counts[now%60]++
}

// Sum 返回最近 60 秒内的查询总数
func (r *SecRing) Sum() int64 {
	now := time.Now().Unix()
	r.mu.Lock()
	defer r.mu.Unlock()
	var sum int64
	for t := now - 59; t <= now; t++ {
		if t > r.cur {
			break
		}
		sum += r.counts[t%60]
	}
	return sum
}

// ListenerInfo 监听器状态
type ListenerInfo struct {
	Proto  string   `json:"proto"`
	Addr   string   `json:"addr"`
	Paths  []string `json:"paths,omitempty"`
	Status string   `json:"status"`
}

// DNSServer DNS 服务器核心
type DNSServer struct {
	rt       *Runtime
	store    *Store
	resolver *Resolver
	cf       *CfECH
	stats    Stats

	mu        sync.Mutex
	dnsSrvs   []*dns.Server
	dohSrv    *http.Server
	listeners []ListenerInfo
}

func NewDNSServer(rt *Runtime, store *Store, resolver *Resolver) *DNSServer {
	s := &DNSServer{rt: rt, store: store, resolver: resolver, cf: NewCfECH(rt)}
	s.stats.Start = time.Now()
	return s
}

func (s *DNSServer) Stats() *Stats { return &s.stats }

/* ---------------- 请求处理 ---------------- */

func (s *DNSServer) handler(proto string) dns.Handler {
	return dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		client := ""
		if a := w.RemoteAddr(); a != nil {
			client, _, _ = net.SplitHostPort(a.String())
		}
		resp := s.process(proto, client, req)
		if err := w.WriteMsg(resp); err != nil {
			log.Printf("[dns] 写应答失败(%s %s): %v", proto, client, err)
		}
	})
}

func (s *DNSServer) incProto(proto string) {
	switch proto {
	case "udp":
		s.stats.UDP.Add(1)
	case "tcp":
		s.stats.TCP.Add(1)
	case "dot":
		s.stats.DoT.Add(1)
	case "doh":
		s.stats.DoH.Add(1)
	}
}

// process 单条 DNS 查询的完整处理：安全拦截 → 缓存 → 解析 → 缓存 → 日志
func (s *DNSServer) process(proto, client string, req *dns.Msg) *dns.Msg {
	s.stats.Total.Add(1)
	s.incProto(proto)
	s.stats.rate.Inc(time.Now().Unix())

	if len(req.Question) == 0 {
		m := new(dns.Msg)
		m.SetRcode(req, dns.RcodeFormatError)
		return m
	}
	q := req.Question[0]
	if q.Qclass != dns.ClassINET {
		m := new(dns.Msg)
		m.SetRcode(req, dns.RcodeNotImplemented)
		return m
	}
	domain := strings.ToLower(strings.TrimSuffix(q.Name, "."))
	qkey := domain + "|" + strconv.Itoa(int(q.Qtype))
	start := time.Now()
	cfg := s.rt.Config()

	// 0. 安全拦截：ANY 查询（防 DNS 放大攻击）
	if cfg.Security.BlockAny && q.Qtype == dns.TypeANY {
		s.stats.Blocked.Add(1)
		m := new(dns.Msg)
		m.SetRcode(req, dns.RcodeRefused)
		s.logQuery(proto, client, domain, q, m, "blocked", time.Since(start))
		return m
	}

	// 1. 查询缓存
	if cfg.Cache.Enabled && q.Qtype != dns.TypeANY {
		if entry, err := s.store.CacheGet(qkey); err == nil && entry != nil {
			s.stats.CacheHit.Add(1)
			resp := s.buildFromCache(req, entry)
			source := "cache"
			if cfg.Security.ForceCfECH {
				ctx, cancel := context.WithTimeout(context.Background(),
					time.Duration(cfg.TimeoutSec+3)*time.Second)
				resp, source = s.withCfECH(ctx, req, resp, source)
				cancel()
			}
			s.logQuery(proto, client, domain, q, resp, source, time.Since(start))
			return resp
		}
	}

	// 2. 解析（递归或转发）
	ctx, cancel := context.WithTimeout(context.Background(),
		time.Duration(cfg.TimeoutSec+3)*time.Second)
	defer cancel()
	resp, source, err := s.resolver.Resolve(ctx, req)
	elapsed := time.Since(start)

	if err != nil || resp == nil {
		if alt, ok := s.applyCfECH(ctx, req, nil); ok {
			s.logQuery(proto, client, domain, q, alt, "cf-ech", elapsed)
			return alt
		}
		s.stats.Fail.Add(1)
		m := new(dns.Msg)
		m.SetRcode(req, dns.RcodeServerFailure)
		log.Printf("[dns] 解析失败 %s %s (%s): %v", domain, dns.TypeToString[q.Qtype], proto, err)
		s.logQuery(proto, client, domain, q, m, "error", elapsed)
		return m
	}
	resp.Id = req.Id

	// 3. 写入缓存（保存上游原始应答，ECH 注入只发生在返回给客户端时）
	if cfg.Cache.Enabled && !resp.Truncated && q.Qtype != dns.TypeANY &&
		(resp.Rcode == dns.RcodeSuccess || resp.Rcode == dns.RcodeNameError) {
		if entry := s.toCacheEntry(domain, q.Qtype, resp, cfg); entry != nil {
			if err := s.store.CachePut(entry); err != nil {
				log.Printf("[cache] 写入失败: %v", err)
			}
		}
	}

	resp, source = s.withCfECH(ctx, req, resp, source)
	s.logQuery(proto, client, domain, q, resp, source, elapsed)
	return resp
}

// withCfECH 在功能开启时为 Cloudflare 站点补上 ECH。缓存里仍是上游原始应答。
func (s *DNSServer) withCfECH(ctx context.Context, req, resp *dns.Msg, source string) (*dns.Msg, string) {
	alt, ok := s.applyCfECH(ctx, req, resp)
	if !ok {
		return resp, source
	}
	if source == "" {
		return alt, "cf-ech"
	}
	return alt, source + "+cf-ech"
}

func (s *DNSServer) applyCfECH(ctx context.Context, req, resp *dns.Msg) (*dns.Msg, bool) {
	if s.cf == nil || !s.rt.Config().Security.ForceCfECH {
		return resp, false
	}
	return s.cf.Apply(ctx, req, resp, s.resolveQuiet)
}

// resolveQuiet 供 ECH 判断使用：走缓存和解析器，不记查询日志、不重复注入。
func (s *DNSServer) resolveQuiet(ctx context.Context, name string, qtype uint16) *dns.Msg {
	if s.resolver == nil {
		return nil
	}
	fqdn := dns.Fqdn(name)
	domain := strings.ToLower(strings.TrimSuffix(fqdn, "."))
	qkey := domain + "|" + strconv.Itoa(int(qtype))
	cfg := s.rt.Config()
	if cfg.Cache.Enabled && s.store != nil {
		if entry, err := s.store.CacheGet(qkey); err == nil && entry != nil {
			req := new(dns.Msg)
			req.SetQuestion(fqdn, qtype)
			return s.buildFromCache(req, entry)
		}
	}
	req := new(dns.Msg)
	req.SetQuestion(fqdn, qtype)
	resp, _, err := s.resolver.Resolve(ctx, req)
	if err != nil || resp == nil {
		return nil
	}
	if cfg.Cache.Enabled && s.store != nil && !resp.Truncated && qtype != dns.TypeANY &&
		(resp.Rcode == dns.RcodeSuccess || resp.Rcode == dns.RcodeNameError) {
		if entry := s.toCacheEntry(domain, qtype, resp, cfg); entry != nil {
			_ = s.store.CachePut(entry)
		}
	}
	return resp
}

func (s *DNSServer) buildFromCache(req *dns.Msg, e *CacheEntry) *dns.Msg {
	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.RecursionAvailable = true
	resp.Rcode = e.Rcode
	remain := int64(1)
	if d := e.Expiry - time.Now().Unix(); d > 1 {
		remain = d
	}
	for _, raw := range e.Records {
		rr, err := dns.NewRR(raw)
		if err != nil {
			continue
		}
		if int64(rr.Header().Ttl) > remain {
			rr.Header().Ttl = uint32(remain)
		}
		if _, ok := rr.(*dns.SOA); ok {
			resp.Ns = append(resp.Ns, rr)
		} else {
			resp.Answer = append(resp.Answer, rr)
		}
	}
	return resp
}

func (s *DNSServer) toCacheEntry(domain string, qtype uint16, resp *dns.Msg, cfg *Config) *CacheEntry {
	now := time.Now().Unix()
	var ttl int64
	var records []string
	for _, rr := range resp.Answer {
		records = append(records, rr.String())
		if h := rr.Header(); ttl == 0 || int64(h.Ttl) < ttl {
			ttl = int64(h.Ttl)
		}
	}
	switch {
	case resp.Rcode == dns.RcodeNameError:
		ttl = 60
		for _, rr := range resp.Ns {
			if soa, ok := rr.(*dns.SOA); ok {
				records = append(records, rr.String())
				if m := int64(soa.Minttl); m < ttl {
					ttl = m
				}
			}
		}
	case ttl == 0:
		ttl = 30 // NODATA 短缓存
	}
	if ttl < int64(cfg.Cache.MinTTL) {
		ttl = int64(cfg.Cache.MinTTL)
	}
	if ttl > int64(cfg.Cache.MaxTTL) {
		ttl = int64(cfg.Cache.MaxTTL)
	}
	return &CacheEntry{
		Key:    domain + "|" + strconv.Itoa(int(qtype)),
		Domain: domain, QType: dns.TypeToString[qtype], QTypeN: qtype,
		Records: records, Rcode: resp.Rcode,
		Expiry: now + ttl, Created: now,
	}
}

func rdataSummary(rr dns.RR) string {
	switch v := rr.(type) {
	case *dns.A:
		return v.A.String()
	case *dns.AAAA:
		return v.AAAA.String()
	case *dns.CNAME:
		return v.Target
	case *dns.NS:
		return v.Ns
	case *dns.PTR:
		return v.Ptr
	case *dns.MX:
		return fmt.Sprintf("%d %s", v.Preference, v.Mx)
	case *dns.TXT:
		return strings.Join(v.Txt, " ")
	case *dns.SOA:
		return v.Ns + " " + v.Mbox
	case *dns.SRV:
		return fmt.Sprintf("%d %d %d %s", v.Priority, v.Weight, v.Port, v.Target)
	case *dns.CAA:
		return fmt.Sprintf("%d %s %s", v.Flag, v.Tag, v.Value)
	case *dns.HTTPS:
		for _, kv := range v.Value {
			if e, ok := kv.(*dns.SVCBECHConfig); ok && len(e.ECH) > 0 {
				return "HTTPS ech"
			}
		}
		return "HTTPS"
	default:
		parts := strings.SplitN(rr.String(), "\t", 5)
		if len(parts) == 5 {
			return parts[4]
		}
		return rr.String()
	}
}

func (s *DNSServer) logQuery(proto, client, domain string, q dns.Question, resp *dns.Msg, source string, elapsed time.Duration) {
	cfg := s.rt.Config()
	if !cfg.Log.Enabled {
		return
	}
	e := &LogEntry{
		TS: time.Now().Unix(), Client: client, Proto: proto,
		Domain: domain, QType: dns.TypeToString[q.Qtype], QTypeN: q.Qtype,
		Rcode: resp.Rcode, RcodeStr: dns.RcodeToString[resp.Rcode],
		Source:    source,
		ElapsedMs: float64(elapsed.Microseconds()) / 1000.0,
		Success:   resp.Rcode == dns.RcodeSuccess,
	}
	for _, rr := range resp.Answer {
		e.Answers = append(e.Answers, rdataSummary(rr))
	}
	if err := s.store.LogInsert(e); err != nil {
		log.Printf("[log] 记录查询日志失败: %v", err)
	}
}

/* ---------------- 监听器管理 ---------------- */

func (s *DNSServer) Listeners() []ListenerInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]ListenerInfo, len(s.listeners))
	copy(out, s.listeners)
	return out
}

func (s *DNSServer) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopLocked()
}

func (s *DNSServer) stopLocked() {
	for _, srv := range s.dnsSrvs {
		_ = srv.Shutdown()
	}
	s.dnsSrvs = nil
	if s.dohSrv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = s.dohSrv.Shutdown(ctx)
		cancel()
		s.dohSrv = nil
	}
	s.listeners = nil
}

// Start 启动所有监听器（首次调用）
func (s *DNSServer) Start() error {
	return s.RestartListeners()
}

// RestartListeners 重启 DNS 监听器（UDP/TCP/DoT/DoH）
func (s *DNSServer) RestartListeners() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopLocked()

	cfg := s.rt.Config()
	tlsCfg, err := s.ensureTLSConfig(cfg)
	if err != nil {
		return fmt.Errorf("加载 TLS 证书失败: %w", err)
	}
	s.listeners = nil

	type spec struct {
		proto, addr string
	}
	specs := []spec{}
	if addr, ok := cfg.Listeners.Active("udp"); ok {
		specs = append(specs, spec{"udp", addr})
	}
	if addr, ok := cfg.Listeners.Active("tcp"); ok {
		specs = append(specs, spec{"tcp", addr})
	}
	if addr, ok := cfg.Listeners.Active("dot"); ok {
		specs = append(specs, spec{"dot", addr})
	}
	if addr, ok := cfg.Listeners.Active("doh"); ok {
		specs = append(specs, spec{"doh", addr})
	}

	var errs []string
	for _, sp := range specs {
		switch sp.proto {
		case "udp":
			pc, err := net.ListenPacket("udp", sp.addr)
			if err != nil {
				errs = append(errs, fmt.Sprintf("udp %s: %v", sp.addr, err))
				continue
			}
			srv := &dns.Server{PacketConn: pc, Handler: s.handler("udp")}
			go func() {
				if err := srv.ActivateAndServe(); err != nil {
					log.Printf("[listener] UDP 服务退出: %v", err)
				}
			}()
			s.dnsSrvs = append(s.dnsSrvs, srv)
		case "tcp":
			ln, err := net.Listen("tcp", sp.addr)
			if err != nil {
				errs = append(errs, fmt.Sprintf("tcp %s: %v", sp.addr, err))
				continue
			}
			srv := &dns.Server{Listener: ln, Handler: s.handler("tcp")}
			go func() {
				if err := srv.ActivateAndServe(); err != nil {
					log.Printf("[listener] TCP 服务退出: %v", err)
				}
			}()
			s.dnsSrvs = append(s.dnsSrvs, srv)
		case "dot":
			ln, err := tls.Listen("tcp", sp.addr, tlsCfg)
			if err != nil {
				errs = append(errs, fmt.Sprintf("dot %s: %v", sp.addr, err))
				continue
			}
			srv := &dns.Server{Listener: ln, Handler: s.handler("dot")}
			go func() {
				if err := srv.ActivateAndServe(); err != nil {
					log.Printf("[listener] DoT 服务退出: %v", err)
				}
			}()
			s.dnsSrvs = append(s.dnsSrvs, srv)
		case "doh":
			mux := http.NewServeMux()
			paths := cfg.Listeners.DoHPaths
			if len(paths) == 0 {
				paths = []string{"/dns-query"}
			}
			for _, p := range paths {
				mux.HandleFunc(p, s.dohHandler)
			}
			hs := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
			ln, err := tls.Listen("tcp", sp.addr, tlsCfg)
			if err != nil {
				errs = append(errs, fmt.Sprintf("doh %s: %v", sp.addr, err))
				continue
			}
			go func() {
				if err := hs.Serve(ln); err != nil && err != http.ErrServerClosed {
					log.Printf("[listener] DoH 服务退出: %v", err)
				}
			}()
			s.dohSrv = hs
		}
		info := ListenerInfo{Proto: sp.proto, Addr: sp.addr, Status: "running"}
		if sp.proto == "doh" {
			info.Paths = append([]string(nil), cfg.Listeners.DoHPaths...)
		}
		s.listeners = append(s.listeners, info)
	}
	if len(errs) > 0 {
		return fmt.Errorf("部分监听器启动失败: %s", strings.Join(errs, "; "))
	}
	return nil
}

/* ---------------- DoH 服务端（RFC 8484） ---------------- */

func (s *DNSServer) dohHandler(w http.ResponseWriter, r *http.Request) {
	var payload []byte
	var err error
	switch r.Method {
	case http.MethodGet:
		b64 := r.URL.Query().Get("dns")
		if b64 == "" {
			http.Error(w, "missing dns parameter", http.StatusBadRequest)
			return
		}
		payload, err = base64.RawURLEncoding.DecodeString(b64)
	case http.MethodPost:
		payload, err = io.ReadAll(io.LimitReader(r.Body, 64<<10))
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	req := new(dns.Msg)
	if err := req.Unpack(payload); err != nil || len(req.Question) == 0 {
		http.Error(w, "invalid dns message", http.StatusBadRequest)
		return
	}
	client, _, _ := net.SplitHostPort(r.RemoteAddr)
	resp := s.process("doh", client, req)
	out, err := resp.Pack()
	if err != nil {
		http.Error(w, "pack error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/dns-message")
	w.Header().Set("Cache-Control", "max-age="+strconv.Itoa(int(time.Now().Unix()%300+30)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(out)
}

/* ---------------- 自签名 TLS 证书 ---------------- */

func (s *DNSServer) ensureTLSConfig(cfg *Config) (*tls.Config, error) {
	if cfg.TLS.CertFile != "" && cfg.TLS.KeyFile != "" {
		cert, err := tls.LoadX509KeyPair(cfg.TLS.CertFile, cfg.TLS.KeyFile)
		if err != nil {
			return nil, err
		}
		return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, nil
	}
	dir := s.rt.Dir()
	certPath := filepath.Join(dir, "selfsigned_cert.pem")
	keyPath := filepath.Join(dir, "selfsigned_key.pem")
	_, certErr := os.Stat(certPath)
	_, keyErr := os.Stat(keyPath)
	if certErr != nil || keyErr != nil {
		if err := generateSelfSigned(certPath, keyPath); err != nil {
			return nil, err
		}
		log.Printf("[tls] 已生成自签名证书: %s", certPath)
	}
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, err
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}, nil
}

func generateSelfSigned(certPath, keyPath string) error {
	host, _ := os.Hostname()
	ips := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				ips = append(ips, ipn.IP)
			}
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host, Organization: []string{"DNS Server"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(10, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{host, "localhost"},
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0600); err != nil {
		return err
	}
	return os.WriteFile(keyPath, keyPEM, 0600)
}
