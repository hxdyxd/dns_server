package main

// dnstest 命令行 DNS 测试客户端，支持 udp/tcp/dot/doh 四种协议
import (
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/miekg/dns"
)

func main() {
	if len(os.Args) < 4 {
		fmt.Println("用法: dnstest <udp|tcp|dot|doh> <host:port 或 URL> <域名> [类型]")
		fmt.Println("示例: dnstest udp 127.0.0.1:5335 example.com")
		fmt.Println("      dnstest dot 127.0.0.1:5853 example.com")
		fmt.Println("      dnstest doh https://127.0.0.1:58443/dns-query example.com")
		os.Exit(1)
	}
	proto, addr, name := os.Args[1], os.Args[2], os.Args[3]
	qtype := "A"
	if len(os.Args) > 4 {
		qtype = strings.ToUpper(os.Args[4])
	}
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), StringToType(qtype))
	m.RecursionDesired = true

	start := time.Now()
	var resp *dns.Msg
	var err error
	switch proto {
	case "udp":
		c := &dns.Client{Net: "udp", Timeout: 5 * time.Second, UDPSize: 1232}
		resp, _, err = c.Exchange(m, addr)
	case "tcp":
		c := &dns.Client{Net: "tcp", Timeout: 5 * time.Second}
		resp, _, err = c.Exchange(m, addr)
	case "dot":
		host := addr
		if i := strings.LastIndex(host, ":"); i > 0 {
			host = host[:i]
		}
		c := &dns.Client{Net: "tcp-tls", Timeout: 5 * time.Second,
			TLSConfig: &tls.Config{ServerName: host, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}}
		resp, _, err = c.Exchange(m, addr)
	case "doh":
		resp, err = dohQuery(m, addr)
	default:
		fmt.Println("未知协议:", proto)
		os.Exit(1)
	}
	if err != nil {
		fmt.Println("查询失败:", err)
		os.Exit(1)
	}
	elapsed := time.Since(start)
	fmt.Printf("协议=%s 耗时=%s Rcode=%s 记录数=%d\n", proto, elapsed.Round(time.Millisecond), dns.RcodeToString[resp.Rcode], len(resp.Answer))
	for _, rr := range resp.Answer {
		fmt.Println("  ", rr.String())
	}
}

func dohQuery(m *dns.Msg, url string) (*dns.Msg, error) {
	payload, err := m.Pack()
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	client := &http.Client{Timeout: 5 * time.Second, Transport: tr}
	req, _ := http.NewRequest(http.MethodPost, url, bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	r := new(dns.Msg)
	if err := r.Unpack(body); err != nil {
		return nil, err
	}
	return r, nil
}

func StringToType(s string) uint16 {
	if t, ok := dns.StringToType[s]; ok {
		return t
	}
	return dns.TypeA
}
