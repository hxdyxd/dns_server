package main

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/crypto/bcrypt"
	"gopkg.in/yaml.v3"
)

// Upstream 上游 DNS 服务器配置（支持 udp/tcp/dot/doh）
type Upstream struct {
	Protocol      string `yaml:"protocol" json:"protocol"`
	Address       string `yaml:"address" json:"address"`
	TLSServerName string `yaml:"tls_server_name,omitempty" json:"tls_server_name,omitempty"`
	Insecure      bool   `yaml:"insecure,omitempty" json:"insecure,omitempty"`
}

type CacheSettings struct {
	Enabled bool   `yaml:"enabled" json:"enabled"`
	MinTTL  uint32 `yaml:"min_ttl" json:"min_ttl"`
	MaxTTL  uint32 `yaml:"max_ttl" json:"max_ttl"`
}

type LogSettings struct {
	Enabled       bool `yaml:"enabled" json:"enabled"`
	RetentionDays int  `yaml:"retention_days" json:"retention_days"`
}

type ListenerSettings struct {
	UDP        string `yaml:"udp" json:"udp"`
	UDPEnabled bool   `yaml:"udp_enabled" json:"udp_enabled"`
	TCP        string `yaml:"tcp" json:"tcp"`
	TCPEnabled bool   `yaml:"tcp_enabled" json:"tcp_enabled"`
	DoT        string `yaml:"dot" json:"dot"`
	DoTEnabled bool   `yaml:"dot_enabled" json:"dot_enabled"`
	DoH        string `yaml:"doh" json:"doh"`
	DoHEnabled bool   `yaml:"doh_enabled" json:"doh_enabled"`
	// DoHPaths DoH 服务路径，可配置多个。缺省为 /dns-query。
	DoHPaths []string `yaml:"doh_paths" json:"doh_paths"`
}

// Active 返回该协议是否应该监听，以及监听地址。
func (l ListenerSettings) Active(proto string) (string, bool) {
	switch proto {
	case "udp":
		return l.UDP, l.UDPEnabled && strings.TrimSpace(l.UDP) != ""
	case "tcp":
		return l.TCP, l.TCPEnabled && strings.TrimSpace(l.TCP) != ""
	case "dot":
		return l.DoT, l.DoTEnabled && strings.TrimSpace(l.DoT) != ""
	case "doh":
		return l.DoH, l.DoHEnabled && strings.TrimSpace(l.DoH) != ""
	default:
		return "", false
	}
}

func (l ListenerSettings) sameAs(o ListenerSettings) bool {
	if l.UDP != o.UDP || l.UDPEnabled != o.UDPEnabled ||
		l.TCP != o.TCP || l.TCPEnabled != o.TCPEnabled ||
		l.DoT != o.DoT || l.DoTEnabled != o.DoTEnabled ||
		l.DoH != o.DoH || l.DoHEnabled != o.DoHEnabled ||
		len(l.DoHPaths) != len(o.DoHPaths) {
		return false
	}
	for i := range l.DoHPaths {
		if l.DoHPaths[i] != o.DoHPaths[i] {
			return false
		}
	}
	return true
}

type TLSSettings struct {
	CertFile string `yaml:"cert_file" json:"cert_file"`
	KeyFile  string `yaml:"key_file" json:"key_file"`
}

type WebSettings struct {
	Listen       string `yaml:"listen" json:"listen"`
	Username     string `yaml:"username" json:"username"`
	PasswordHash string `yaml:"password_hash" json:"-"`
}

type SecuritySettings struct {
	// 屏蔽 ANY 查询（DNS 放大攻击防护，返回 REFUSED）
	BlockAny bool `yaml:"block_any" json:"block_any"`
	// ForceCfECH 对走 Cloudflare CDN 的域名强制在应答里附带 ECH。默认关闭。
	ForceCfECH bool `yaml:"force_cf_ech" json:"force_cf_ech"`
}

type Config struct {
	Mode       string           `yaml:"mode" json:"mode"` // recursive | forward
	Upstreams  []Upstream       `yaml:"upstreams" json:"upstreams"`
	TimeoutSec int              `yaml:"timeout_seconds" json:"timeout_seconds"`
	Listeners  ListenerSettings `yaml:"listeners" json:"listeners"`
	TLS        TLSSettings      `yaml:"tls" json:"tls"`
	Cache      CacheSettings    `yaml:"cache" json:"cache"`
	Log        LogSettings      `yaml:"log" json:"log"`
	Security   SecuritySettings `yaml:"security" json:"security"`
	Web        WebSettings      `yaml:"web" json:"web"`
	Database   string           `yaml:"database" json:"database"`
}

var validProtocols = map[string]bool{"udp": true, "tcp": true, "dot": true, "doh": true}

func hashPassword(pw string) string {
	b, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
	if err != nil {
		return ""
	}
	return string(b)
}

func defaultConfig() *Config {
	return &Config{
		Mode: "forward",
		Upstreams: []Upstream{
			{Protocol: "udp", Address: "223.5.5.5:53"},
			{Protocol: "udp", Address: "119.29.29.29:53"},
			{Protocol: "doh", Address: "https://223.5.5.5/dns-query"},
		},
		TimeoutSec: 5,
		Listeners: ListenerSettings{
			UDP: ":53", UDPEnabled: true,
			TCP: ":53", TCPEnabled: true,
			DoT: ":853", DoTEnabled: true,
			DoH: ":8443", DoHEnabled: true,
			DoHPaths: []string{"/dns-query"},
		},
		TLS:      TLSSettings{},
		Cache:    CacheSettings{Enabled: true, MinTTL: 30, MaxTTL: 86400},
		Log:      LogSettings{Enabled: true, RetentionDays: 30},
		Security: SecuritySettings{BlockAny: true},
		Web:      WebSettings{Listen: ":8080", Username: "admin", PasswordHash: hashPassword("admin")},
		Database: "dns.db",
	}
}

// Validate 校验并修正配置
func (c *Config) Validate() error {
	if c.Mode != "recursive" && c.Mode != "forward" {
		return fmt.Errorf("mode 必须为 recursive 或 forward")
	}
	if c.Mode == "forward" && len(c.Upstreams) == 0 {
		return fmt.Errorf("转发模式至少需要一个上游服务器")
	}
	for i, u := range c.Upstreams {
		if !validProtocols[u.Protocol] {
			return fmt.Errorf("上游 #%d 协议无效: %s（支持 udp/tcp/dot/doh）", i+1, u.Protocol)
		}
		if u.Address == "" {
			return fmt.Errorf("上游 #%d 地址为空", i+1)
		}
	}
	if c.TimeoutSec < 1 {
		c.TimeoutSec = 3
	}
	if c.TimeoutSec > 30 {
		c.TimeoutSec = 30
	}
	if c.Cache.MinTTL < 1 {
		c.Cache.MinTTL = 1
	}
	if c.Cache.MaxTTL < c.Cache.MinTTL {
		c.Cache.MaxTTL = c.Cache.MinTTL
	}
	if c.Log.RetentionDays < 1 {
		c.Log.RetentionDays = 1
	}
	if c.Log.RetentionDays > 3650 {
		c.Log.RetentionDays = 3650
	}
	if c.Web.Listen == "" {
		c.Web.Listen = ":8080"
	}
	if c.Web.Username == "" {
		c.Web.Username = "admin"
	}
	if c.Web.PasswordHash == "" {
		c.Web.PasswordHash = hashPassword("admin")
	}
	if err := c.normalizeListeners(); err != nil {
		return err
	}
	return nil
}

func (c *Config) normalizeListeners() error {
	check := func(name string, enabled bool, addr string) error {
		if enabled && strings.TrimSpace(addr) == "" {
			return fmt.Errorf("已启用 %s 监听，但地址为空", name)
		}
		return nil
	}
	if err := check("UDP", c.Listeners.UDPEnabled, c.Listeners.UDP); err != nil {
		return err
	}
	if err := check("TCP", c.Listeners.TCPEnabled, c.Listeners.TCP); err != nil {
		return err
	}
	if err := check("DoT", c.Listeners.DoTEnabled, c.Listeners.DoT); err != nil {
		return err
	}
	if err := check("DoH", c.Listeners.DoHEnabled, c.Listeners.DoH); err != nil {
		return err
	}
	if c.Listeners.DoHPaths == nil {
		c.Listeners.DoHPaths = []string{"/dns-query"}
	}
	seen := map[string]bool{}
	var paths []string
	for _, raw := range c.Listeners.DoHPaths {
		p, err := normalizeDoHPath(raw)
		if err != nil {
			return err
		}
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		paths = append(paths, p)
	}
	if len(paths) == 0 {
		if c.Listeners.DoHEnabled {
			return fmt.Errorf("启用 DoH 时至少需要一个服务路径")
		}
		paths = []string{"/dns-query"}
	}
	c.Listeners.DoHPaths = paths
	return nil
}

func normalizeDoHPath(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", nil
	}
	if strings.ContainsAny(p, " ?#") || strings.Contains(p, "..") {
		return "", fmt.Errorf("DoH 路径无效: %s", raw)
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	p = path.Clean(p)
	if p == "/" || p == "." || !strings.HasPrefix(p, "/") {
		return "", fmt.Errorf("DoH 路径无效: %s", raw)
	}
	return p, nil
}

// Save 原子化写盘
func (c *Config) Save(path string) error {
	data, err := yaml.Marshal(c)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func loadConfig(path string) (*Config, error) {
	cfg := defaultConfig()
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			if err := cfg.Validate(); err != nil {
				return nil, err
			}
			if err := cfg.Save(path); err != nil {
				return nil, err
			}
			return cfg, nil
		}
		return nil, err
	}
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("解析配置失败: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// Runtime 支持热更新的运行时配置（copy-on-write）
type Runtime struct {
	path string
	mu   sync.RWMutex
	cfg  *Config
}

func NewRuntime(cfg *Config, path string) *Runtime {
	return &Runtime{cfg: cfg, path: path}
}

func (r *Runtime) Config() *Config {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.cfg
}

func (r *Runtime) Dir() string {
	if r.path == "" {
		return "."
	}
	return filepath.Dir(r.path)
}

// Update 修改配置：fn 修改副本，校验通过后写盘并原子替换
func (r *Runtime) Update(fn func(*Config) error) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	nb := *r.cfg
	if err := fn(&nb); err != nil {
		return err
	}
	if err := nb.Validate(); err != nil {
		return err
	}
	if err := nb.Save(r.path); err != nil {
		return err
	}
	r.cfg = &nb
	return nil
}
