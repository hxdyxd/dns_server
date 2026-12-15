package main

import (
	"fmt"
	"os"
	"path/filepath"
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
	UDP string `yaml:"udp" json:"udp"`
	TCP string `yaml:"tcp" json:"tcp"`
	DoT string `yaml:"dot" json:"dot"`
	DoH string `yaml:"doh" json:"doh"`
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

type SplitSettings struct {
	CN       []Upstream `yaml:"cn" json:"cn"`             // 国内上游
	Overseas []Upstream `yaml:"overseas" json:"overseas"` // 境外上游
}

type SecuritySettings struct {
	// 屏蔽 ANY 查询（DNS 放大攻击防护，返回 REFUSED）
	BlockAny bool `yaml:"block_any" json:"block_any"`
	// ForceCfECH 对走 Cloudflare CDN 的域名强制在应答里附带 ECH。默认关闭。
	ForceCfECH bool `yaml:"force_cf_ech" json:"force_cf_ech"`
}

type Config struct {
	Mode       string           `yaml:"mode" json:"mode"` // recursive | forward | split
	Upstreams  []Upstream       `yaml:"upstreams" json:"upstreams"`
	Split      SplitSettings    `yaml:"split" json:"split"`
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
		Listeners:  ListenerSettings{UDP: ":53", TCP: ":53", DoT: ":853", DoH: ":8443"},
		TLS:        TLSSettings{},
		Cache:      CacheSettings{Enabled: true, MinTTL: 30, MaxTTL: 86400},
		Log:        LogSettings{Enabled: true, RetentionDays: 30},
		Security:   SecuritySettings{BlockAny: true},
		Split: SplitSettings{
			CN: []Upstream{
				{Protocol: "udp", Address: "223.5.5.5:53"},
				{Protocol: "udp", Address: "119.29.29.29:53"},
			},
			Overseas: []Upstream{
				{Protocol: "doh", Address: "https://1.1.1.1/dns-query"},
				{Protocol: "doh", Address: "https://8.8.8.8/dns-query"},
			},
		},
		Web:      WebSettings{Listen: ":8080", Username: "admin", PasswordHash: hashPassword("admin")},
		Database: "dns.db",
	}
}

// Validate 校验并修正配置
func (c *Config) Validate() error {
	switch c.Mode {
	case "recursive", "forward", "split":
	default:
		return fmt.Errorf("mode 必须为 recursive、forward 或 split")
	}
	if err := validateUpstreams(c.Upstreams, "转发模式", c.Mode == "forward"); err != nil {
		return err
	}
	if err := validateUpstreams(c.Split.CN, "分流模式的国内上游", c.Mode == "split"); err != nil {
		return err
	}
	if err := validateUpstreams(c.Split.Overseas, "分流模式的境外上游", c.Mode == "split"); err != nil {
		return err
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
	return nil
}

func validateUpstreams(ups []Upstream, what string, required bool) error {
	if required && len(ups) == 0 {
		return fmt.Errorf("%s至少需要一个上游服务器", what)
	}
	for i, u := range ups {
		if !validProtocols[u.Protocol] {
			return fmt.Errorf("%s #%d 协议无效: %s（支持 udp/tcp/dot/doh）", what, i+1, u.Protocol)
		}
		if u.Address == "" {
			return fmt.Errorf("%s #%d 地址为空", what, i+1)
		}
	}
	return nil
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
