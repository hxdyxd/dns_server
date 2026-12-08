package main

import (
	"context"
	_ "embed"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
)

//go:embed webui/index.html
var indexHTML []byte

var version = "1.1.0"

func main() {
	configPath := flag.String("c", "config.yaml", "配置文件路径")
	chpass := flag.String("chpass", "", "修改 Web 管理密码后退出（用法: -chpass 新密码）")
	showVer := flag.Bool("v", false, "显示版本")
	flag.Parse()

	if *showVer {
		fmt.Println("dns-server", version)
		return
	}

	cfg, err := loadConfig(*configPath)
	if err != nil {
		log.Fatalf("加载配置失败: %v", err)
	}

	// 仅修改密码模式
	if *chpass != "" {
		if len(*chpass) < 8 {
			log.Fatalf("密码长度至少 8 位")
		}
		rt := NewRuntime(cfg, *configPath)
		if err := rt.Update(func(c *Config) error {
			c.Web.PasswordHash = hashPassword(*chpass)
			return nil
		}); err != nil {
			log.Fatalf("修改密码失败: %v", err)
		}
		fmt.Println("密码修改成功")
		return
	}

	rt := NewRuntime(cfg, *configPath)
	store, err := OpenStore(cfg.Database)
	if err != nil {
		log.Fatalf("打开数据库失败: %v", err)
	}
	resolver := NewResolver(rt)
	dnssrv := NewDNSServer(rt, store, resolver)

	if err := dnssrv.Start(); err != nil {
		log.Printf("[警告] %v", err)
	}
	for _, l := range dnssrv.Listeners() {
		log.Printf("[listener] %s 监听 %s", strings.ToUpper(l.Proto), l.Addr)
	}

	web := NewWebServer(rt, store, dnssrv)
	if err := web.Start(); err != nil {
		log.Fatalf("[web] %v", err)
	}
	log.Printf("[web] 管理后台 http://%s （用户: %s）", cfg.Web.Listen, cfg.Web.Username)

	// 后台任务：缓存过期清理、日志保留天数清理、Cloudflare ECH 配置刷新
	go backgroundJobs(rt, store)
	go dnssrv.cf.Maintain()

	log.Printf("dns-server %s 启动完成（模式: %s）", version, cfg.Mode)

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	log.Println("正在退出…")
	dnssrv.Stop()
	web.Stop()
	_ = store.Close()
}

// backgroundJobs 周期性清理过期缓存与超期日志
func backgroundJobs(rt *Runtime, store *Store) {
	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		if n, err := store.CacheCleanup(); err == nil && n > 0 {
			log.Printf("[cache] 清理过期条目 %d 条", n)
		}
		_ = store.CacheTrim(100000)
		days := rt.Config().Log.RetentionDays
		if days > 0 {
			if n, err := store.LogCleanup(days); err == nil && n > 0 {
				log.Printf("[log] 按保留 %d 天策略清理日志 %d 条", days, n)
			}
		}
	}
}

func contextWithTimeout(d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), d)
}
