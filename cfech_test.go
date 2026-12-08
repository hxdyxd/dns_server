package main

import (
	"bytes"
	"context"
	"net"
	"testing"

	"github.com/miekg/dns"
	"gopkg.in/yaml.v3"
)

func TestForceCfECHDefaultOff(t *testing.T) {
	if defaultConfig().Security.ForceCfECH {
		t.Fatal("force_cf_ech 默认应为关闭")
	}
	cfg := defaultConfig()
	if err := yaml.Unmarshal([]byte("security:\n  force_cf_ech: true\n"), cfg); err != nil {
		t.Fatal(err)
	}
	if !cfg.Security.ForceCfECH {
		t.Fatal("未能从配置打开 force_cf_ech")
	}
	if !cfg.Security.BlockAny {
		t.Fatal("未出现在配置里的 block_any 不应被关掉")
	}
}

func TestCloudflareNets(t *testing.T) {
	cf := NewCfECH(nil)
	if len(cf.nets) < 15 {
		t.Fatalf("内置网段过少: %d", len(cf.nets))
	}
	yes := []string{"104.16.1.1", "104.24.1.1", "172.64.0.1", "2606:4700::1", "2a06:98c0::1"}
	no := []string{"8.8.8.8", "1.1.1.1", "104.15.255.255", "2001:db8::1"}
	for _, s := range yes {
		if !cf.contains(net.ParseIP(s)) {
			t.Fatalf("%s 应属于 Cloudflare", s)
		}
	}
	for _, s := range no {
		if cf.contains(net.ParseIP(s)) {
			t.Fatalf("%s 不应属于 Cloudflare CDN 网段", s)
		}
	}
}

func TestApplySkipsNonCloudflare(t *testing.T) {
	cf := seeded()
	req := question("www.example.com.", dns.TypeA)
	resp := answer(req, "www.example.com. 60 IN A 8.8.8.8")
	out, ok := cf.Apply(context.Background(), req, resp, boomLookup(t))
	if ok || out != resp {
		t.Fatal("非 Cloudflare 地址不应注入 ECH")
	}
}

func TestApplyAddsECHOnA(t *testing.T) {
	cf := seeded()
	req := question("www.example.com.", dns.TypeA)
	resp := answer(req, "www.example.com. 120 IN A 104.16.1.1")
	out, ok := cf.Apply(context.Background(), req, resp, boomLookup(t))
	if !ok {
		t.Fatal("应注入 ECH")
	}
	if len(out.Answer) != 1 || out.Answer[0].Header().Rrtype != dns.TypeA {
		t.Fatalf("A 应答被改写: %v", out.Answer)
	}
	h := httpsIn(t, out.Extra)
	if h.Hdr.Name != "www.example.com." {
		t.Fatalf("owner = %s", h.Hdr.Name)
	}
	if !bytes.Equal(echBytes(t, h), testECH) {
		t.Fatalf("ech = %x", echBytes(t, h))
	}
	if _, err := out.Pack(); err != nil {
		t.Fatal(err)
	}
}

func TestApplySynthesizesHTTPSAnswer(t *testing.T) {
	cf := seeded()
	req := question("www.example.com.", dns.TypeHTTPS)
	resp := answer(req)
	called := false
	out, ok := cf.Apply(context.Background(), req, resp, func(_ context.Context, name string, qt uint16) *dns.Msg {
		if qt != dns.TypeA {
			return nil
		}
		called = true
		if name != "www.example.com." {
			t.Fatalf("lookup %s", name)
		}
		return answer(question(name, dns.TypeA), "www.example.com. 60 IN A 104.16.1.1")
	})
	if !called || !ok {
		t.Fatalf("called=%v ok=%v", called, ok)
	}
	h := httpsIn(t, out.Answer)
	if !bytes.Equal(echBytes(t, h), testECH) {
		t.Fatal("应答段缺少 ech")
	}
	if len(h.Value) < 2 || h.Value[0].Key() > h.Value[len(h.Value)-1].Key() {
		t.Fatal("SvcParam 未按键值排序")
	}
	if _, err := out.Pack(); err != nil {
		t.Fatal(err)
	}
	back := new(dns.Msg)
	raw, _ := out.Pack()
	if err := back.Unpack(raw); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(echBytes(t, httpsIn(t, back.Answer)), testECH) {
		t.Fatal("解包后 ech 丢失")
	}
}

func TestApplyIgnoresNonCloudflareHTTPS(t *testing.T) {
	cf := seeded()
	req := question("www.example.com.", dns.TypeHTTPS)
	resp := answer(req)
	out, ok := cf.Apply(context.Background(), req, resp, func(_ context.Context, name string, qt uint16) *dns.Msg {
		if qt != dns.TypeA {
			return nil
		}
		return answer(question(name, dns.TypeA), "www.example.com. 60 IN A 8.8.8.8")
	})
	if ok || len(out.Answer) != 0 {
		t.Fatal("普通网站的 HTTPS 查询不应伪造 ECH")
	}
}

func TestApplyPatchesExistingHTTPS(t *testing.T) {
	cf := seeded()
	req := question("www.example.com.", dns.TypeHTTPS)
	resp := answer(req, `www.example.com. 60 IN HTTPS 1 . alpn="h3,h2" ipv4hint=104.16.1.1`)
	out, ok := cf.Apply(context.Background(), req, resp, boomLookup(t))
	if !ok {
		t.Fatal("已有 HTTPS 记录时应补上 ech")
	}
	if len(out.Answer) != 1 {
		t.Fatalf("不应新增记录: %d", len(out.Answer))
	}
	h := httpsIn(t, out.Answer)
	if !bytes.Equal(echBytes(t, h), testECH) {
		t.Fatal("ech 未写入原记录")
	}
	alpn := false
	for _, kv := range h.Value {
		if a, ok := kv.(*dns.SVCBAlpn); ok && len(a.Alpn) == 2 {
			alpn = true
		}
	}
	if !alpn {
		t.Fatal("原有 alpn 被覆盖")
	}
}

func TestApplyKeepsExistingECH(t *testing.T) {
	cf := seeded()
	req := question("www.example.com.", dns.TypeHTTPS)
	resp := answer(req, "www.example.com. 60 IN HTTPS 1 . ipv4hint=104.16.1.1 ech=AEX+DQBB")
	out, ok := cf.Apply(context.Background(), req, resp, boomLookup(t))
	if ok || out != resp {
		t.Fatal("上游已经带 ech 时不应改写")
	}
}

func TestApplyCNAMEGoesToAdditional(t *testing.T) {
	cf := seeded()
	req := question("www.example.com.", dns.TypeA)
	resp := answer(req,
		"www.example.com. 120 IN CNAME www.example.com.cdn.cloudflare.net.",
		"www.example.com.cdn.cloudflare.net. 120 IN A 104.16.1.1",
	)
	out, ok := cf.Apply(context.Background(), req, resp, boomLookup(t))
	if !ok {
		t.Fatal("CNAME 到 Cloudflare 应注入 ECH")
	}
	for _, rr := range out.Answer {
		if _, isHTTPS := rr.(*dns.HTTPS); isHTTPS {
			t.Fatal("CNAME 应答段不应再放 HTTPS")
		}
	}
	h := httpsIn(t, out.Extra)
	if h.Hdr.Name != "www.example.com.cdn.cloudflare.net." {
		t.Fatalf("ECH 应挂在 CNAME 目标上，实际 %s", h.Hdr.Name)
	}
}

func TestApplyRewritesHTTPSFailure(t *testing.T) {
	cf := seeded()
	req := question("www.example.com.", dns.TypeHTTPS)
	resp := new(dns.Msg)
	resp.SetRcode(req, dns.RcodeServerFailure)
	out, ok := cf.Apply(context.Background(), req, resp, func(_ context.Context, name string, qt uint16) *dns.Msg {
		if qt != dns.TypeA {
			return nil
		}
		return answer(question(name, dns.TypeA), "www.example.com. 60 IN A 172.64.1.1")
	})
	if !ok || out.Rcode != dns.RcodeSuccess {
		t.Fatalf("HTTPS 失败时应改成带 ECH 的成功应答 ok=%v rcode=%d", ok, out.Rcode)
	}
	if httpsIn(t, out.Answer) == nil {
		t.Fatal("缺少 HTTPS 应答")
	}
}

func TestApplyNXDOMAINUntouched(t *testing.T) {
	cf := seeded()
	req := question("missing.example.", dns.TypeHTTPS)
	resp := new(dns.Msg)
	resp.SetRcode(req, dns.RcodeNameError)
	out, ok := cf.Apply(context.Background(), req, resp, boomLookup(t))
	if ok || out.Rcode != dns.RcodeNameError {
		t.Fatal("NXDOMAIN 不应注入")
	}
}

var testECH = []byte{0x00, 0x08, 0x00, 0x01, 0x02}

func seeded() *CfECH {
	cf := NewCfECH(nil)
	cf.seedECH(testECH)
	return cf
}

func question(name string, qtype uint16) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	return m
}

func answer(req *dns.Msg, rrs ...string) *dns.Msg {
	m := new(dns.Msg)
	m.SetReply(req)
	m.RecursionAvailable = true
	for _, s := range rrs {
		rr, err := dns.NewRR(s)
		if err != nil {
			panic(err)
		}
		m.Answer = append(m.Answer, rr)
	}
	return m
}

func boomLookup(t *testing.T) addrLookup {
	t.Helper()
	return func(context.Context, string, uint16) *dns.Msg {
		t.Fatal("不应发起额外查询")
		return nil
	}
}

func httpsIn(t *testing.T, rrs []dns.RR) *dns.HTTPS {
	t.Helper()
	for _, rr := range rrs {
		if h, ok := rr.(*dns.HTTPS); ok {
			return h
		}
	}
	t.Fatalf("没有 HTTPS 记录: %v", rrs)
	return nil
}

func echBytes(t *testing.T, h *dns.HTTPS) []byte {
	t.Helper()
	for _, kv := range h.Value {
		if e, ok := kv.(*dns.SVCBECHConfig); ok {
			return e.ECH
		}
	}
	t.Fatal("HTTPS 记录没有 ech")
	return nil
}
