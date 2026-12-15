package main

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
)

const sessionCookie = "dnssrv_sid"
const sessionTTL = 24 * time.Hour

// WebServer Web 管理后台
type WebServer struct {
	rt     *Runtime
	store  *Store
	dnssrv *DNSServer

	mu       sync.Mutex
	sessions map[string]time.Time
	fails    map[string]int
	lockTill map[string]time.Time

	srvMu     sync.Mutex
	srv       *http.Server
	ln        net.Listener
	restartCh chan string // 新监听地址
}

func NewWebServer(rt *Runtime, store *Store, dnssrv *DNSServer) *WebServer {
	return &WebServer{
		rt: rt, store: store, dnssrv: dnssrv,
		sessions:  map[string]time.Time{},
		fails:     map[string]int{},
		lockTill:  map[string]time.Time{},
		restartCh: make(chan string, 1),
	}
}

/* ---------------- 生命周期 ---------------- */

func (w *WebServer) Start() error {
	w.srvMu.Lock()
	addr := w.rt.Config().Web.Listen
	mux := w.buildMux()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		w.srvMu.Unlock()
		return fmt.Errorf("Web 监听 %s 失败: %w", addr, err)
	}
	w.ln = ln
	w.srv = &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	w.srvMu.Unlock()
	go func() {
		if err := w.srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			fmt.Printf("[web] 服务退出: %v\n", err)
		}
	}()
	go w.restartLoop()
	return nil
}

// restartLoop 处理 Web 端口变更：先停旧监听，再监听新端口
func (w *WebServer) restartLoop() {
	for newAddr := range w.restartCh {
		w.srvMu.Lock()
		if w.srv != nil {
			ctx, cancel := contextWithTimeout(2 * time.Second)
			_ = w.srv.Shutdown(ctx)
			cancel()
		}
		mux := w.buildMux()
		ln, err := net.Listen("tcp", newAddr)
		if err != nil {
			fmt.Printf("[web] 切换监听 %s 失败: %v（保持原端口）\n", newAddr, err)
			// 回退到旧地址
			old := w.rt.Config().Web.Listen
			ln, err = net.Listen("tcp", old)
			if err != nil {
				fmt.Printf("[web] 回退监听 %s 也失败: %v\n", old, err)
				w.srvMu.Unlock()
				continue
			}
			newAddr = old
		}
		w.ln = ln
		w.srv = &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
		srv := w.srv
		w.srvMu.Unlock()
		go func() {
			if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
				fmt.Printf("[web] 服务退出: %v\n", err)
			}
		}()
		fmt.Printf("[web] 已切换监听地址: %s\n", newAddr)
	}
}

func (w *WebServer) Stop() {
	w.srvMu.Lock()
	defer w.srvMu.Unlock()
	if w.srv != nil {
		ctx, cancel := contextWithTimeout(2 * time.Second)
		_ = w.srv.Shutdown(ctx)
		cancel()
	}
}

// Restart 异步重启 Web 监听到新地址
func (w *WebServer) Restart(newAddr string) {
	select {
	case w.restartCh <- newAddr:
	default:
	}
}

/* ---------------- 路由 ---------------- */

func (w *WebServer) buildMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/login", w.handleLogin)
	mux.HandleFunc("/api/logout", w.handleLogout)
	mux.HandleFunc("/api/me", w.auth(w.handleMe))
	mux.HandleFunc("/api/stats", w.auth(w.handleStats))
	mux.HandleFunc("/api/dashboard", w.auth(w.handleDashboard))
	mux.HandleFunc("/api/dashboard/timeline", w.auth(w.handleDashboardTimeline))
	mux.HandleFunc("/api/cache", w.auth(w.handleCache))
	mux.HandleFunc("/api/cache/entry", w.auth(w.handleCacheEntry))
	mux.HandleFunc("/api/cache/purge", w.auth(w.handleCachePurge))
	mux.HandleFunc("/api/logs", w.auth(w.handleLogs))
	mux.HandleFunc("/api/config", w.auth(w.handleConfig))
	mux.HandleFunc("/api/password", w.auth(w.handlePassword))
	mux.HandleFunc("/api/listeners/restart", w.auth(w.handleRestartListeners))
	mux.HandleFunc("/", w.handleIndex)
	return mux
}

type webHandler func(http.ResponseWriter, *http.Request)

func (w *WebServer) auth(next webHandler) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(sessionCookie)
		if err != nil || !w.validSession(c.Value) {
			jsonError(rw, "未登录或会话已过期", http.StatusUnauthorized)
			return
		}
		next(rw, r)
	}
}

/* ---------------- 会话与登录 ---------------- */

func (w *WebServer) validSession(token string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	exp, ok := w.sessions[token]
	if !ok {
		return false
	}
	if time.Now().After(exp) {
		delete(w.sessions, token)
		return false
	}
	w.sessions[token] = time.Now().Add(sessionTTL) // 滑动续期
	return true
}

func (w *WebServer) newSession() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	token := hex.EncodeToString(b)
	w.mu.Lock()
	defer w.mu.Unlock()
	// 顺便清理过期会话
	now := time.Now()
	for k, exp := range w.sessions {
		if now.After(exp) {
			delete(w.sessions, k)
		}
	}
	w.sessions[token] = now.Add(sessionTTL)
	return token
}

func (w *WebServer) dropAllSessions() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.sessions = map[string]time.Time{}
}

func (w *WebServer) clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (w *WebServer) handleLogin(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonError(rw, "方法不支持", http.StatusMethodNotAllowed)
		return
	}
	ip := w.clientIP(r)
	w.mu.Lock()
	if t, ok := w.lockTill[ip]; ok {
		if time.Now().Before(t) {
			w.mu.Unlock()
			jsonError(rw, "失败次数过多，请稍后再试", http.StatusTooManyRequests)
			return
		}
		delete(w.lockTill, ip)
		delete(w.fails, ip)
	}
	w.mu.Unlock()

	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := readJSON(r, &body); err != nil {
		jsonError(rw, "请求格式错误", http.StatusBadRequest)
		return
	}
	cfg := w.rt.Config()
	userOK := subtle.ConstantTimeCompare([]byte(body.Username), []byte(cfg.Web.Username)) == 1
	passOK := bcrypt.CompareHashAndPassword([]byte(cfg.Web.PasswordHash), []byte(body.Password)) == nil
	if !userOK || !passOK {
		w.mu.Lock()
		w.fails[ip]++
		if w.fails[ip] >= 5 {
			w.lockTill[ip] = time.Now().Add(5 * time.Minute)
			delete(w.fails, ip)
		}
		w.mu.Unlock()
		jsonError(rw, "用户名或密码错误", http.StatusUnauthorized)
		return
	}
	w.mu.Lock()
	delete(w.fails, ip)
	delete(w.lockTill, ip)
	w.mu.Unlock()

	token := w.newSession()
	http.SetCookie(rw, &http.Cookie{
		Name: sessionCookie, Value: token, Path: "/",
		HttpOnly: true, SameSite: http.SameSiteStrictMode,
		MaxAge: int(sessionTTL.Seconds()),
	})
	jsonOK(rw, map[string]interface{}{"username": cfg.Web.Username})
}

func (w *WebServer) handleLogout(rw http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		w.mu.Lock()
		delete(w.sessions, c.Value)
		w.mu.Unlock()
	}
	http.SetCookie(rw, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1})
	jsonOK(rw, nil)
}

func (w *WebServer) handleMe(rw http.ResponseWriter, r *http.Request) {
	jsonOK(rw, map[string]interface{}{"username": w.rt.Config().Web.Username})
}

/* ---------------- 统计 ---------------- */

func (w *WebServer) handleStats(rw http.ResponseWriter, r *http.Request) {
	st := w.dnssrv.Stats()
	total := st.Total.Load()
	hits := st.CacheHit.Load()
	hitRate := 0.0
	if total > 0 {
		hitRate = float64(hits) / float64(total) * 100
	}
	logTotal, log24h, topDomains, topClients, err := w.store.LogStats()
	if err != nil {
		jsonError(rw, err.Error(), http.StatusInternalServerError)
		return
	}
	cacheEntries, _ := w.store.CacheCount()
	jsonOK(rw, map[string]interface{}{
		"uptime_seconds": int64(time.Since(st.Start).Seconds()),
		"version":        version,
		"mode":           w.rt.Config().Mode,
		"total_queries":  total,
		"cache_hits":     hits,
		"hit_rate":       hitRate,
		"failures":       st.Fail.Load(),
		"by_proto": map[string]int64{
			"udp": st.UDP.Load(), "tcp": st.TCP.Load(),
			"dot": st.DoT.Load(), "doh": st.DoH.Load(),
		},
		"cache_entries": cacheEntries,
		"log_total":     logTotal,
		"log_24h":       log24h,
		"top_domains":   topDomains,
		"top_clients":   topClients,
		"listeners":     w.dnssrv.Listeners(),
	})
}

/* ---------------- 监控大屏 ---------------- */

type Alert struct {
	Level  string `json:"level"` // critical | warning | info | ok
	Title  string `json:"title"`
	Detail string `json:"detail"`
}

func (w *WebServer) handleDashboard(rw http.ResponseWriter, r *http.Request) {
	cfg := w.rt.Config()
	st := w.dnssrv.Stats()
	now := time.Now().Unix()

	w5, _ := w.store.WindowStats(now - 300)
	w60, _ := w.store.WindowStats(now - 3600)
	live, _, _ := w.store.LogList(LogFilter{Limit: 15})

	var dbSize int64
	if fi, err := os.Stat(cfg.Database); err == nil {
		dbSize = fi.Size()
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	total := st.Total.Load()
	hits := st.CacheHit.Load()
	hitRate := 0.0
	if total > 0 {
		hitRate = float64(hits) / float64(total) * 100
	}
	servfailRate := 0.0
	if w5 != nil && w5.Total > 0 {
		servfailRate = float64(w5.Errors) / float64(w5.Total) * 100
	}
	clients1h := int64(0)
	if w60 != nil {
		clients1h = w60.Clients
	}

	jsonOK(rw, map[string]interface{}{
		"version":          version,
		"mode":             cfg.Mode,
		"uptime_seconds":   int64(time.Since(st.Start).Seconds()),
		"rate_60s":         st.rate.Sum(),
		"total_queries":    total,
		"cache_hits":       hits,
		"hit_rate":         hitRate,
		"failures":         st.Fail.Load(),
		"blocked_any":      st.Blocked.Load(),
		"queries_24h":      w.w24h(),
		"avg_ms_5m":        avgMs(w5),
		"servfail_rate_5m": servfailRate,
		"clients_1h":       clients1h,
		"by_proto": map[string]int64{
			"udp": st.UDP.Load(), "tcp": st.TCP.Load(),
			"dot": st.DoT.Load(), "doh": st.DoH.Load(),
		},
		"listeners": w.dnssrv.Listeners(),
		"alerts":    w.buildAlerts(cfg, st, w5, w60, dbSize),
		"live":      live,
		"system": map[string]interface{}{
			"mem_alloc":  ms.Alloc,
			"mem_sys":    ms.Sys,
			"goroutines": runtime.NumGoroutine(),
			"db_size":    dbSize,
		},
	})
}

func avgMs(w *WindowStats) float64 {
	if w == nil {
		return 0
	}
	return w.AvgMs
}

func (w *WebServer) w24h() int64 {
	ws, err := w.store.WindowStats(time.Now().Unix() - 86400)
	if err != nil || ws == nil {
		return 0
	}
	return ws.Total
}

func (w *WebServer) handleDashboardTimeline(rw http.ResponseWriter, r *http.Request) {
	points, err := w.store.TimelineMinutes(60)
	if err != nil {
		jsonError(rw, err.Error(), http.StatusInternalServerError)
		return
	}
	since := time.Now().Unix() - 3600
	topDomains, _ := w.store.topGroup("domain", since)
	topClients, _ := w.store.topGroup("client", since)
	jsonOK(rw, map[string]interface{}{
		"timeline":    points,
		"top_domains": topDomains,
		"top_clients": topClients,
	})
}

// buildAlerts 基于实时数据计算告警
func (w *WebServer) buildAlerts(cfg *Config, st *Stats, w5, w60 *WindowStats, dbSize int64) []Alert {
	var alerts []Alert

	// 监听器异常
	expect := 0
	if cfg.Listeners.UDP != "" {
		expect++
	}
	if cfg.Listeners.TCP != "" {
		expect++
	}
	if cfg.Listeners.DoT != "" {
		expect++
	}
	if cfg.Listeners.DoH != "" {
		expect++
	}
	running := len(w.dnssrv.Listeners())
	if running < expect {
		missing := expect - running
		alerts = append(alerts, Alert{"critical", "监听器运行异常",
			fmt.Sprintf("有 %d 个监听器未能启动（配置 %d 个，运行 %d 个），请检查端口占用或重启监听器", missing, expect, running)})
	}

	// SERVFAIL 比例
	if w5 != nil && w5.Total >= 20 && w5.Errors*100 > w5.Total*20 {
		alerts = append(alerts, Alert{"critical", "SERVFAIL 比例过高",
			fmt.Sprintf("最近 5 分钟 %d 次查询中 %d 次失败（%.1f%%），上游可能异常，建议切换上游或检查网络",
				w5.Total, w5.Errors, float64(w5.Errors)/float64(w5.Total)*100)})
	}

	// 平均延迟
	if w5 != nil && w5.Total >= 10 && w5.AvgMs > 500 {
		alerts = append(alerts, Alert{"warning", "平均解析延迟偏高",
			fmt.Sprintf("最近 5 分钟平均延迟 %.0fms，超过 500ms 阈值，建议检查上游质量", w5.AvgMs)})
	}

	// 单客户端流量集中
	if w5 != nil && w5.Total >= 100 && w5.MaxClientCount*100 > w5.Total*60 {
		alerts = append(alerts, Alert{"warning", "单客户端流量异常集中",
			fmt.Sprintf("客户端 %s 贡献了最近 5 分钟 %.0f%% 的查询，可能存在滥用或异常程序",
				w5.MaxClient, float64(w5.MaxClientCount)/float64(w5.Total)*100)})
	}

	// 缓存命中率
	if w60 != nil && w60.Total >= 50 {
		hr := float64(w60.Hits) / float64(w60.Total) * 100
		if hr < 20 {
			alerts = append(alerts, Alert{"info", "缓存命中率偏低",
				fmt.Sprintf("最近 1 小时命中率仅 %.1f%%，可确认缓存已启用或查询域名较为分散", hr)})
		}
	}

	// 日志关闭
	if !cfg.Log.Enabled {
		alerts = append(alerts, Alert{"info", "查询日志已关闭",
			"图表与历史记录数据将不完整，可在系统设置中开启"})
	}

	// 数据库体积
	if dbSize > 100<<20 {
		alerts = append(alerts, Alert{"info", "数据库体积较大",
			fmt.Sprintf("SQLite 已达 %.1fMB，建议缩短日志保留天数", float64(dbSize)/1048576)})
	}

	if len(alerts) == 0 {
		alerts = append(alerts, Alert{"ok", "系统运行正常",
			fmt.Sprintf("全部监听器在线，%d 分钟内无异常指标", 5)})
	}
	return alerts
}

/* ---------------- 缓存管理 ---------------- */

func (w *WebServer) handleCache(rw http.ResponseWriter, r *http.Request) {
	search := strings.ToLower(r.URL.Query().Get("search"))
	page, pageSize := pageParams(r)
	entries, total, err := w.store.CacheList(search, pageSize, (page-1)*pageSize)
	if err != nil {
		jsonError(rw, err.Error(), http.StatusInternalServerError)
		return
	}
	jsonOK(rw, map[string]interface{}{
		"entries": entries, "total": total, "page": page, "page_size": pageSize,
	})
}

func (w *WebServer) handleCacheEntry(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		jsonError(rw, "方法不支持", http.StatusMethodNotAllowed)
		return
	}
	key := r.URL.Query().Get("key")
	if key == "" {
		jsonError(rw, "缺少 key", http.StatusBadRequest)
		return
	}
	if err := w.store.CacheDelete(key); err != nil {
		jsonError(rw, err.Error(), http.StatusInternalServerError)
		return
	}
	jsonOK(rw, nil)
}

func (w *WebServer) handleCachePurge(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonError(rw, "方法不支持", http.StatusMethodNotAllowed)
		return
	}
	if err := w.store.CachePurge(); err != nil {
		jsonError(rw, err.Error(), http.StatusInternalServerError)
		return
	}
	jsonOK(rw, nil)
}

/* ---------------- 查询历史 ---------------- */

func (w *WebServer) handleLogs(rw http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := LogFilter{
		Domain: strings.ToLower(q.Get("domain")),
		Client: q.Get("client"),
		Limit:  50, Offset: 0,
	}
	if v, err := strconv.ParseInt(q.Get("start"), 10, 64); err == nil {
		f.Start = v
	}
	if v, err := strconv.ParseInt(q.Get("end"), 10, 64); err == nil {
		f.End = v
	}
	f.Limit, f.Offset = pageParamsOffset(r)
	entries, total, err := w.store.LogList(f)
	if err != nil {
		jsonError(rw, err.Error(), http.StatusInternalServerError)
		return
	}
	jsonOK(rw, map[string]interface{}{
		"entries": entries, "total": total,
		"page": f.Offset/f.Limit + 1, "page_size": f.Limit,
	})
}

/* ---------------- 配置管理 ---------------- */

func (w *WebServer) handleConfig(rw http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		cfg := w.rt.Config()
		c := *cfg
		c.Web.PasswordHash = ""
		c.TLS = TLSSettings{}
		jsonOK(rw, c)
	case http.MethodPost:
		var body struct {
			Mode        string           `json:"mode"`
			Upstreams   []Upstream       `json:"upstreams"`
			Split       *SplitSettings   `json:"split"`
			TimeoutSec  int              `json:"timeout_seconds"`
			Listeners   ListenerSettings `json:"listeners"`
			Cache       CacheSettings    `json:"cache"`
			Log         LogSettings      `json:"log"`
			Security    SecuritySettings `json:"security"`
			WebListen   string           `json:"web_listen"`
			WebUsername string           `json:"web_username"`
		}
		if err := readJSON(r, &body); err != nil {
			jsonError(rw, "请求格式错误: "+err.Error(), http.StatusBadRequest)
			return
		}
		old := w.rt.Config()
		var dnsListenersChanged, webChanged bool
		if err := w.rt.Update(func(c *Config) error {
			c.Mode = body.Mode
			c.Upstreams = body.Upstreams
			if body.Split != nil {
				c.Split = *body.Split
			}
			c.TimeoutSec = body.TimeoutSec
			if body.Listeners != (ListenerSettings{}) {
				dnsListenersChanged = body.Listeners != old.Listeners
				c.Listeners = body.Listeners
			}
			c.Cache = body.Cache
			c.Log = body.Log
			c.Security = body.Security
			if body.WebListen != "" {
				webChanged = body.WebListen != old.Web.Listen
				c.Web.Listen = body.WebListen
			}
			if body.WebUsername != "" {
				c.Web.Username = body.WebUsername
			}
			return nil
		}); err != nil {
			jsonError(rw, "保存配置失败: "+err.Error(), http.StatusBadRequest)
			return
		}
		resp := map[string]interface{}{"ok": true}
		// 监听器变更 → 立即生效
		if dnsListenersChanged {
			if err := w.dnssrv.RestartListeners(); err != nil {
				resp["dns_listeners"] = err.Error()
			} else {
				resp["dns_listeners"] = "已重启"
			}
		}
		if webChanged {
			resp["web"] = "已切换监听地址"
			w.Restart(body.WebListen) // 异步，先返回响应
		}
		jsonOK(rw, resp)
	default:
		jsonError(rw, "方法不支持", http.StatusMethodNotAllowed)
	}
}

func (w *WebServer) handlePassword(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonError(rw, "方法不支持", http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := readJSON(r, &body); err != nil {
		jsonError(rw, "请求格式错误", http.StatusBadRequest)
		return
	}
	if len(body.NewPassword) < 8 {
		jsonError(rw, "新密码长度至少 8 位", http.StatusBadRequest)
		return
	}
	if bcrypt.CompareHashAndPassword([]byte(w.rt.Config().Web.PasswordHash), []byte(body.OldPassword)) != nil {
		jsonError(rw, "原密码错误", http.StatusBadRequest)
		return
	}
	if err := w.rt.Update(func(c *Config) error {
		c.Web.PasswordHash = hashPassword(body.NewPassword)
		return nil
	}); err != nil {
		jsonError(rw, err.Error(), http.StatusInternalServerError)
		return
	}
	w.dropAllSessions() // 所有会话失效，强制重新登录
	jsonOK(rw, map[string]interface{}{"message": "密码已修改，请重新登录"})
}

func (w *WebServer) handleRestartListeners(rw http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonError(rw, "方法不支持", http.StatusMethodNotAllowed)
		return
	}
	if err := w.dnssrv.RestartListeners(); err != nil {
		jsonError(rw, err.Error(), http.StatusInternalServerError)
		return
	}
	jsonOK(rw, map[string]interface{}{"listeners": w.dnssrv.Listeners()})
}

/* ---------------- 静态页面 ---------------- */

func (w *WebServer) handleIndex(rw http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(rw, r)
		return
	}
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = rw.Write(indexHTML)
}

/* ---------------- 工具函数 ---------------- */

func jsonOK(rw http.ResponseWriter, data interface{}) {
	rw.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(rw).Encode(map[string]interface{}{"ok": true, "data": data})
}

func jsonError(rw http.ResponseWriter, msg string, code int) {
	rw.Header().Set("Content-Type", "application/json; charset=utf-8")
	rw.WriteHeader(code)
	_ = json.NewEncoder(rw).Encode(map[string]interface{}{"ok": false, "error": msg})
}

func readJSON(r *http.Request, v interface{}) error {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		return err
	}
	if len(body) == 0 {
		return fmt.Errorf("空请求体")
	}
	return json.Unmarshal(body, v)
}

func pageParams(r *http.Request) (page, pageSize int) {
	page, pageSize = 1, 50
	if v, err := strconv.Atoi(r.URL.Query().Get("page")); err == nil && v > 0 {
		page = v
	}
	if v, err := strconv.Atoi(r.URL.Query().Get("page_size")); err == nil && v > 0 && v <= 200 {
		pageSize = v
	}
	return
}

func pageParamsOffset(r *http.Request) (limit, offset int) {
	page, pageSize := pageParams(r)
	return pageSize, (page - 1) * pageSize
}
