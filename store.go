package main

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	_ "modernc.org/sqlite"
)

// Store SQLite 存储层：DNS 缓存 + 查询日志
type Store struct {
	db *sql.DB
}

func OpenStore(path string) (*Store, error) {
	dsn := "file:" + path + "?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // SQLite 单写者，避免锁竞争
	db.SetMaxIdleConns(2)
	db.SetConnMaxLifetime(0)
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error { return s.db.Close() }

func (s *Store) migrate() error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS cache (
			key       TEXT PRIMARY KEY,
			domain    TEXT NOT NULL,
			qtype     TEXT NOT NULL,
			qtype_n   INTEGER NOT NULL,
			records   TEXT NOT NULL,
			rcode     INTEGER NOT NULL,
			expiry    INTEGER NOT NULL,
			created   INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_cache_domain ON cache(domain)`,
		`CREATE INDEX IF NOT EXISTS idx_cache_expiry ON cache(expiry)`,
		`CREATE TABLE IF NOT EXISTS query_log (
			id         INTEGER PRIMARY KEY AUTOINCREMENT,
			ts         INTEGER NOT NULL,
			client     TEXT NOT NULL,
			proto      TEXT NOT NULL,
			domain     TEXT NOT NULL,
			qtype      TEXT NOT NULL,
			qtype_n    INTEGER NOT NULL,
			rcode      INTEGER NOT NULL,
			rcode_str  TEXT NOT NULL,
			answers    TEXT NOT NULL,
			source     TEXT NOT NULL,
			elapsed_ms REAL NOT NULL,
			success    INTEGER NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_log_ts ON query_log(ts)`,
		`CREATE INDEX IF NOT EXISTS idx_log_domain ON query_log(domain)`,
		`CREATE INDEX IF NOT EXISTS idx_log_client ON query_log(client)`,
	}
	for _, q := range stmts {
		if _, err := s.db.Exec(q); err != nil {
			return fmt.Errorf("初始化数据库失败: %w", err)
		}
	}
	return nil
}

/* ---------------- 缓存 ---------------- */

type CacheEntry struct {
	Key     string   `json:"key"`
	Domain  string   `json:"domain"`
	QType   string   `json:"qtype"`
	QTypeN  uint16   `json:"-"`
	Records []string `json:"records"`
	Rcode   int      `json:"rcode"`
	Expiry  int64    `json:"expiry"`
	Created int64    `json:"created"`
}

func (s *Store) CacheGet(key string) (*CacheEntry, error) {
	row := s.db.QueryRow(
		`SELECT key, domain, qtype, qtype_n, records, rcode, expiry, created
		 FROM cache WHERE key=? AND expiry > ?`, key, time.Now().Unix())
	var e CacheEntry
	var recordsJSON string
	if err := row.Scan(&e.Key, &e.Domain, &e.QType, &e.QTypeN, &recordsJSON, &e.Rcode, &e.Expiry, &e.Created); err != nil {
		if err == sql.ErrNoRows {
			return nil, nil
		}
		return nil, err
	}
	if err := json.Unmarshal([]byte(recordsJSON), &e.Records); err != nil {
		return nil, err
	}
	return &e, nil
}

func (s *Store) CachePut(e *CacheEntry) error {
	recordsJSON, _ := json.Marshal(e.Records)
	_, err := s.db.Exec(
		`INSERT INTO cache(key, domain, qtype, qtype_n, records, rcode, expiry, created)
		 VALUES(?,?,?,?,?,?,?,?)
		 ON CONFLICT(key) DO UPDATE SET records=excluded.records, rcode=excluded.rcode,
		   expiry=excluded.expiry, created=excluded.created`,
		e.Key, e.Domain, e.QType, e.QTypeN, string(recordsJSON), e.Rcode, e.Expiry, e.Created)
	return err
}

func (s *Store) CacheList(search string, limit, offset int) ([]CacheEntry, int64, error) {
	where := ""
	args := []interface{}{}
	if search != "" {
		where = " WHERE domain LIKE ?"
		args = append(args, "%"+strings.ToLower(search)+"%")
	}
	var total int64
	if err := s.db.QueryRow("SELECT COUNT(*) FROM cache"+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	q := `SELECT key, domain, qtype, qtype_n, records, rcode, expiry, created
	      FROM cache` + where + ` ORDER BY domain, qtype LIMIT ? OFFSET ?`
	args = append(args, limit, offset)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []CacheEntry
	for rows.Next() {
		var e CacheEntry
		var recordsJSON string
		if err := rows.Scan(&e.Key, &e.Domain, &e.QType, &e.QTypeN, &recordsJSON, &e.Rcode, &e.Expiry, &e.Created); err != nil {
			return nil, 0, err
		}
		_ = json.Unmarshal([]byte(recordsJSON), &e.Records)
		out = append(out, e)
	}
	return out, total, rows.Err()
}

func (s *Store) CacheCount() (int64, error) {
	var n int64
	err := s.db.QueryRow("SELECT COUNT(*) FROM cache").Scan(&n)
	return n, err
}

func (s *Store) CacheDelete(key string) error {
	_, err := s.db.Exec("DELETE FROM cache WHERE key=?", key)
	return err
}

func (s *Store) CachePurge() error {
	_, err := s.db.Exec("DELETE FROM cache")
	return err
}

func (s *Store) CacheCleanup() (int64, error) {
	res, err := s.db.Exec("DELETE FROM cache WHERE expiry <= ?", time.Now().Unix())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// CacheTrim 保持缓存条目数不超过 max，删除最早过期的条目
func (s *Store) CacheTrim(max int64) error {
	var n int64
	if err := s.db.QueryRow("SELECT COUNT(*) FROM cache").Scan(&n); err != nil || n <= max {
		return err
	}
	_, err := s.db.Exec(
		`DELETE FROM cache WHERE key IN (SELECT key FROM cache ORDER BY expiry ASC LIMIT ?)`, n-max)
	return err
}

/* ---------------- 查询日志 ---------------- */

type LogEntry struct {
	ID        int64    `json:"id"`
	TS        int64    `json:"ts"`
	Client    string   `json:"client"`
	Proto     string   `json:"proto"`
	Domain    string   `json:"domain"`
	QType     string   `json:"qtype"`
	QTypeN    uint16   `json:"-"`
	Rcode     int      `json:"rcode"`
	RcodeStr  string   `json:"rcode_str"`
	Answers   []string `json:"answers"`
	Source    string   `json:"source"`
	ElapsedMs float64  `json:"elapsed_ms"`
	Success   bool     `json:"success"`
}

func (s *Store) LogInsert(e *LogEntry) error {
	if e.TS == 0 {
		e.TS = time.Now().Unix()
	}
	answers, _ := json.Marshal(e.Answers)
	_, err := s.db.Exec(
		`INSERT INTO query_log(ts, client, proto, domain, qtype, qtype_n, rcode, rcode_str, answers, source, elapsed_ms, success)
		 VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`,
		e.TS, e.Client, e.Proto, e.Domain, e.QType, e.QTypeN, e.Rcode, e.RcodeStr,
		string(answers), e.Source, e.ElapsedMs, boolToInt(e.Success))
	return err
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

type LogFilter struct {
	Domain string
	Client string
	Start  int64 // unix 秒，0 表示不限
	End    int64
	Limit  int
	Offset int
}

func (s *Store) LogList(f LogFilter) ([]LogEntry, int64, error) {
	where := " WHERE 1=1"
	args := []interface{}{}
	if f.Domain != "" {
		where += " AND domain LIKE ?"
		args = append(args, "%"+strings.ToLower(f.Domain)+"%")
	}
	if f.Client != "" {
		where += " AND client LIKE ?"
		args = append(args, "%"+f.Client+"%")
	}
	if f.Start > 0 {
		where += " AND ts >= ?"
		args = append(args, f.Start)
	}
	if f.End > 0 {
		where += " AND ts <= ?"
		args = append(args, f.End)
	}
	var total int64
	if err := s.db.QueryRow("SELECT COUNT(*) FROM query_log"+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	q := `SELECT id, ts, client, proto, domain, qtype, qtype_n, rcode, rcode_str, answers, source, elapsed_ms, success
	      FROM query_log` + where + ` ORDER BY id DESC LIMIT ? OFFSET ?`
	args = append(args, f.Limit, f.Offset)
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	var out []LogEntry
	for rows.Next() {
		var e LogEntry
		var answersJSON string
		var success int
		if err := rows.Scan(&e.ID, &e.TS, &e.Client, &e.Proto, &e.Domain, &e.QType, &e.QTypeN,
			&e.Rcode, &e.RcodeStr, &answersJSON, &e.Source, &e.ElapsedMs, &success); err != nil {
			return nil, 0, err
		}
		e.Success = success == 1
		_ = json.Unmarshal([]byte(answersJSON), &e.Answers)
		out = append(out, e)
	}
	return out, total, rows.Err()
}

// LogCleanup 删除超过保留天数的日志，返回删除条数
func (s *Store) LogCleanup(days int) (int64, error) {
	cutoff := time.Now().AddDate(0, 0, -days).Unix()
	res, err := s.db.Exec("DELETE FROM query_log WHERE ts < ?", cutoff)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

/* ---------------- 监控大屏 ---------------- */

// MinutePoint 每分钟聚合数据点
type MinutePoint struct {
	TS     int64   `json:"ts"` // 分钟起始 unix 秒
	Total  int64   `json:"total"`
	Hits   int64   `json:"hits"`   // 缓存命中
	Errors int64   `json:"errors"` // SERVFAIL
	AvgMs  float64 `json:"avg_ms"`
}

// TimelineMinutes 返回最近 n 分钟的每分钟聚合（空档补零）
func (s *Store) TimelineMinutes(n int) ([]MinutePoint, error) {
	now := time.Now().Unix()
	start := (now - int64(n*60)) / 60 * 60
	rows, err := s.db.Query(`
		SELECT (ts/60)*60 AS b, COUNT(*),
		       COALESCE(SUM(CASE WHEN source='cache' THEN 1 ELSE 0 END),0),
		       COALESCE(SUM(CASE WHEN rcode=2 THEN 1 ELSE 0 END),0),
		       COALESCE(AVG(elapsed_ms),0)
		FROM query_log WHERE ts >= ? GROUP BY b ORDER BY b`, start)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	m := map[int64]MinutePoint{}
	for rows.Next() {
		var p MinutePoint
		if err := rows.Scan(&p.TS, &p.Total, &p.Hits, &p.Errors, &p.AvgMs); err != nil {
			return nil, err
		}
		m[p.TS] = p
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]MinutePoint, 0, n)
	for t := start; t <= now; t += 60 {
		if p, ok := m[t]; ok {
			out = append(out, p)
		} else {
			out = append(out, MinutePoint{TS: t})
		}
	}
	return out, nil
}

// WindowStats 时间窗口内的聚合统计
type WindowStats struct {
	Total          int64   `json:"total"`
	Hits           int64   `json:"hits"`
	Errors         int64   `json:"errors"` // SERVFAIL 数
	AvgMs          float64 `json:"avg_ms"`
	Clients        int64   `json:"clients"`
	MaxClient      string  `json:"max_client"`
	MaxClientCount int64   `json:"max_client_count"`
}

func (s *Store) WindowStats(since int64) (*WindowStats, error) {
	w := &WindowStats{}
	err := s.db.QueryRow(`
		SELECT COUNT(*),
		       COALESCE(SUM(CASE WHEN source='cache' THEN 1 ELSE 0 END),0),
		       COALESCE(SUM(CASE WHEN rcode=2 THEN 1 ELSE 0 END),0),
		       COALESCE(AVG(elapsed_ms),0),
		       COUNT(DISTINCT client)
		FROM query_log WHERE ts >= ?`, since).Scan(
		&w.Total, &w.Hits, &w.Errors, &w.AvgMs, &w.Clients)
	if err != nil {
		return nil, err
	}
	_ = s.db.QueryRow(`
		SELECT client, COUNT(*) c FROM query_log WHERE ts >= ?
		GROUP BY client ORDER BY c DESC LIMIT 1`, since).Scan(&w.MaxClient, &w.MaxClientCount)
	return w, nil
}

/* ---------------- 统计 ---------------- */

type KV struct {
	Key   string `json:"key"`
	Value int64  `json:"value"`
}

func (s *Store) LogStats() (total, last24h int64, topDomains, topClients []KV, err error) {
	now := time.Now().Unix()
	if err = s.db.QueryRow("SELECT COUNT(*) FROM query_log").Scan(&total); err != nil {
		return
	}
	if err = s.db.QueryRow("SELECT COUNT(*) FROM query_log WHERE ts > ?", now-86400).Scan(&last24h); err != nil {
		return
	}
	topDomains, err = s.topGroup("domain", now-86400)
	if err != nil {
		return
	}
	topClients, err = s.topGroup("client", now-86400)
	return
}

func (s *Store) topGroup(col string, since int64) ([]KV, error) {
	rows, err := s.db.Query(
		`SELECT `+col+`, COUNT(*) c FROM query_log WHERE ts > ? GROUP BY `+col+` ORDER BY c DESC LIMIT 10`, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []KV
	for rows.Next() {
		var k KV
		if err := rows.Scan(&k.Key, &k.Value); err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}
