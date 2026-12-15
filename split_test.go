package main

import (
	"net"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func TestIPInChina(t *testing.T) {
	in := []string{"223.5.5.5", "119.29.29.29", "114.114.114.114", "180.76.76.76", "2400:3200::1", "240e::1"}
	out := []string{"1.1.1.1", "8.8.8.8", "9.9.9.9", "127.0.0.1", "10.1.2.3", "192.168.1.1", "2606:4700:4700::1111", "2001:4860:4860::8888"}
	for _, s := range in {
		if !ipInChina(net.ParseIP(s)) {
			t.Errorf("%s 应判定为境内", s)
		}
	}
	for _, s := range out {
		if ipInChina(net.ParseIP(s)) {
			t.Errorf("%s 不应判定为境内", s)
		}
	}
}

func TestPickSplit(t *testing.T) {
	cnIP := msgA("223.5.5.5")
	ovIP := msgA("1.1.1.1")
	mixed := msgA("223.5.5.5", "1.1.1.1")
	cname := msgCNAME()
	nx := msgRcode(dns.RcodeNameError)

	cases := []struct {
		name    string
		cn, ov  *groupResult
		addr    bool
		wantSrc string
		wantIP  string
		wantErr bool
	}{
		{"国内境内优先", res(cnIP, "udp://223.5.5.5:53", nil), res(ovIP, "doh://1.1.1.1", nil), true, "split:cn:", "223.5.5.5", false},
		{"两边都是境外地址用境外", res(ovIP, "udp://223.5.5.5:53", nil), res(msgA("8.8.8.8"), "doh://1.1.1.1", nil), true, "split:overseas:", "8.8.8.8", false},
		{"国内失败用境外", res(nil, "", errFail()), res(ovIP, "doh://1.1.1.1", nil), true, "split:overseas:", "1.1.1.1", false},
		{"境外只回境内地址则丢弃", res(ovIP, "udp://223.5.5.5:53", nil), res(cnIP, "doh://1.1.1.1", nil), true, "split:cn:", "1.1.1.1", false},
		{"国内失败且境外只有境内地址时兜底", res(nil, "", errFail()), res(cnIP, "doh://1.1.1.1", nil), true, "split:overseas:", "223.5.5.5", false},
		{"国内无地址境外有境外地址", res(nx, "udp://223.5.5.5:53", nil), res(ovIP, "doh://1.1.1.1", nil), true, "split:overseas:", "1.1.1.1", false},
		{"两边都无地址用国内", res(nx, "udp://223.5.5.5:53", nil), res(nx, "doh://1.1.1.1", nil), true, "split:cn:", "", false},
		{"国内混合地址仍用国内", res(mixed, "udp://223.5.5.5:53", nil), res(ovIP, "doh://1.1.1.1", nil), true, "split:cn:", "223.5.5.5", false},
		{"非地址查询国内失败才用境外", res(nil, "", errFail()), res(cname, "doh://1.1.1.1", nil), false, "split:overseas:", "", false},
		{"两边都失败", res(nil, "", errFail()), res(nil, "", errFail()), true, "", "", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, src, err := pickSplit(tc.cn, tc.ov, tc.addr)
			if tc.wantErr {
				if err == nil {
					t.Fatal("期望失败")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(src, tc.wantSrc) {
				t.Fatalf("来源 %q 不以 %q 开头", src, tc.wantSrc)
			}
			if tc.wantIP != "" && !answerHas(resp, tc.wantIP) {
				t.Fatalf("应答不含 %s: %v", tc.wantIP, resp.Answer)
			}
		})
	}
}

func TestValidateSplitRequiresBothSides(t *testing.T) {
	c := defaultConfig()
	c.Mode = "split"
	c.Split.Overseas = nil
	if err := c.Validate(); err == nil {
		t.Fatal("缺少境外上游时应校验失败")
	}
	c = defaultConfig()
	c.Mode = "forward"
	c.Split.CN = nil
	c.Split.Overseas = nil
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}

func res(m *dns.Msg, label string, err error) *groupResult {
	return &groupResult{resp: m, label: label, err: err}
}

type failErr struct{}

func (failErr) Error() string { return "fail" }
func errFail() error          { return failErr{} }

func msgA(ips ...string) *dns.Msg {
	m := new(dns.Msg)
	m.Response = true
	m.Rcode = dns.RcodeSuccess
	for _, s := range ips {
		ip := net.ParseIP(s)
		if v4 := ip.To4(); v4 != nil {
			m.Answer = append(m.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   v4,
			})
			continue
		}
		m.Answer = append(m.Answer, &dns.AAAA{
			Hdr:  dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60},
			AAAA: ip,
		})
	}
	return m
}

func msgCNAME() *dns.Msg {
	m := new(dns.Msg)
	m.Response = true
	m.Rcode = dns.RcodeSuccess
	m.Answer = []dns.RR{&dns.CNAME{
		Hdr:    dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
		Target: "example.net.",
	}}
	return m
}

func msgRcode(code int) *dns.Msg {
	m := new(dns.Msg)
	m.Response = true
	m.Rcode = code
	return m
}

func answerHas(m *dns.Msg, ip string) bool {
	for _, rr := range m.Answer {
		switch v := rr.(type) {
		case *dns.A:
			if v.A.String() == ip {
				return true
			}
		case *dns.AAAA:
			if v.AAAA.String() == ip {
				return true
			}
		}
	}
	return false
}
