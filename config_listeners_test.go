package main

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestLegacyListenersStayEnabled(t *testing.T) {
	cfg := defaultConfig()
	raw := []byte(`
listeners:
  udp: ":53"
  tcp: ":53"
  dot: ":853"
  doh: ":8444"
`)
	if err := yaml.Unmarshal(raw, cfg); err != nil {
		t.Fatal(err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, proto := range []string{"udp", "tcp", "dot", "doh"} {
		if _, ok := cfg.Listeners.Active(proto); !ok {
			t.Fatalf("%s 在旧配置里应保持启用", proto)
		}
	}
	if len(cfg.Listeners.DoHPaths) != 1 || cfg.Listeners.DoHPaths[0] != "/dns-query" {
		t.Fatalf("缺省路径 = %v", cfg.Listeners.DoHPaths)
	}
}

func TestDoHPathsNormalized(t *testing.T) {
	cfg := defaultConfig()
	cfg.Listeners.DoHPaths = []string{"/dns-query/", "dns-query", "/custom", " /resolver "}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(cfg.Listeners.DoHPaths, ",")
	if got != "/dns-query,/custom,/resolver" {
		t.Fatalf("paths = %s", got)
	}
}

func TestListenerSwitchRequiresAddress(t *testing.T) {
	cfg := defaultConfig()
	cfg.Listeners.UDPEnabled = true
	cfg.Listeners.UDP = "  "
	if err := cfg.Validate(); err == nil {
		t.Fatal("启用但地址为空时应失败")
	}
	cfg = defaultConfig()
	cfg.Listeners.UDPEnabled = false
	cfg.Listeners.UDP = ":53"
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if _, ok := cfg.Listeners.Active("udp"); ok {
		t.Fatal("关闭的 UDP 不应监听")
	}
}

func TestRejectBadDoHPath(t *testing.T) {
	cfg := defaultConfig()
	cfg.Listeners.DoHPaths = []string{"/dns-query/../admin"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("含 .. 的路径应被拒绝")
	}
}
