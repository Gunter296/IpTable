// Package webtest dựng môi trường test cho các handler Web: DB thật, đồng hồ giả, client có cookie/CSRF.
package webtest

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"itablev2/engine/internal/db/testdb"
	"itablev2/engine/internal/web/app"
	"itablev2/engine/internal/web/auth"
	"itablev2/engine/internal/web/server"
)

// Clock là đồng hồ giả dùng chung giữa test và server.
type Clock struct {
	mu sync.Mutex
	t  time.Time
}

// Now trả thời điểm hiện tại của đồng hồ giả.
func (c *Clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

// Advance tiến đồng hồ thêm d.
func (c *Clock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// Env là môi trường test: pool, server, đồng hồ.
type Env struct {
	T     *testing.T
	Pool  *pgxpool.Pool
	Srv   *server.Server
	Clock *Clock
	Ctx   context.Context
	Cfg   server.Config
}

// root trả thư mục gốc repo.
func root() string {
	_, f, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(f), "..", "..", "..", "..")
}

// New dựng Env trống (chưa có dữ liệu mẫu) với app đầy đủ.
func New(t *testing.T) *Env { return NewCfg(t, nil) }

// NewCfg như New; mut (nếu có) chỉnh cấu hình server trước khi dựng (thư mục upload/inbox mặc định là thư mục tạm của test).
func NewCfg(t *testing.T, mut func(*server.Config)) *Env {
	t.Helper()
	pool := testdb.New(t)
	clk := &Clock{t: time.Date(2026, 12, 8, 1, 0, 0, 0, time.UTC)}
	cfg := server.Config{UploadDir: filepath.Join(t.TempDir(), "_upload"), InboxDir: t.TempDir(), MaintDailyAt: "02:00",
		SchemasDir: filepath.Join(root(), "schemas"), PolicyYAML: filepath.Join(root(), "config", "policy.v1.yaml")}
	if mut != nil {
		mut(&cfg)
	}
	srv := app.Build(cfg, pool, clk.Now)
	return &Env{T: t, Pool: pool, Srv: srv, Clock: clk, Ctx: context.Background(), Cfg: cfg}
}

// NewSeeded như New, thêm 4 server mẫu (samples.sql) và dữ liệu Web (web-seed.sql).
func NewSeeded(t *testing.T) *Env { return NewSeededCfg(t, nil) }

// NewSeededCfg như NewSeeded với cấu hình chỉnh bởi mut.
func NewSeededCfg(t *testing.T, mut func(*server.Config)) *Env {
	t.Helper()
	e := NewCfg(t, mut)
	testdb.LoadSQL(t, e.Pool, filepath.Join(root(), "testdata", "sql", "samples.sql"))
	testdb.LoadSQL(t, e.Pool, filepath.Join(root(), "testdata", "sql", "web-seed.sql"))
	return e
}

// AddUser tạo user với mật khẩu cho trước, trả id.
func (e *Env) AddUser(name, pw, role string, mustChange bool) int64 {
	e.T.Helper()
	h, err := auth.HashPassword(pw)
	if err != nil {
		e.T.Fatal(err)
	}
	var id int64
	err = e.Pool.QueryRow(e.Ctx, `INSERT INTO web_user(username,full_name,role,password_hash,must_change)
		VALUES ($1,$1,$2,$3,$4) RETURNING user_id`, name, role, h, mustChange).Scan(&id)
	if err != nil {
		e.T.Fatal(err)
	}
	return id
}

// Resp là phản hồi đã đọc.
type Resp struct {
	Code   int
	Body   []byte
	Header http.Header
}

// JSON giải mã thân vào v.
func (r *Resp) JSON(t testing.TB, v any) {
	t.Helper()
	if err := json.Unmarshal(r.Body, v); err != nil {
		t.Fatalf("JSON %q: %v", r.Body, err)
	}
}

// ErrCode trả error.code của phản hồi lỗi ("" nếu không phải lỗi).
func (r *Resp) ErrCode() string {
	var e struct{ Error struct{ Code string } }
	_ = json.Unmarshal(r.Body, &e)
	return e.Error.Code
}

// Client là trình duyệt giả có cookie phiên và CSRF.
type Client struct {
	Env    *Env
	Cookie *http.Cookie
	CSRF   string
	IP     string
}

// Anon trả client chưa đăng nhập.
func (e *Env) Anon() *Client { return &Client{Env: e, IP: "10.1.1.1:1234"} }

// Login đăng nhập và trả client; test fail nếu không phải 200.
func (e *Env) Login(user, pw string) *Client {
	e.T.Helper()
	c := e.Anon()
	r := c.Do("POST", "/api/login", map[string]string{"username": user, "password": pw})
	if r.Code != 200 {
		e.T.Fatalf("login %s: %d %s", user, r.Code, r.Body)
	}
	return c
}

// Do gửi request JSON; tự gắn cookie và CSRF; lưu cookie/CSRF khi login.
func (c *Client) Do(method, path string, body any) *Resp {
	var rd *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	return c.Raw(method, path, rd, "application/json", true)
}

// Raw gửi request với thân tuỳ ý; withCSRF=false để thử thiếu CSRF.
func (c *Client) Raw(method, path string, body *bytes.Reader, ctype string, withCSRF bool) *Resp {
	req := httptest.NewRequest(method, path, body)
	req.RemoteAddr = c.IP
	req.Header.Set("Content-Type", ctype)
	req.Header.Set("User-Agent", "webtest")
	if c.Cookie != nil {
		req.AddCookie(c.Cookie)
	}
	if withCSRF && c.CSRF != "" {
		req.Header.Set("X-CSRF-Token", c.CSRF)
	}
	rec := httptest.NewRecorder()
	c.Env.Srv.ServeHTTP(rec, req)
	res := &Resp{Code: rec.Code, Body: rec.Body.Bytes(), Header: rec.Header()}
	c.capture(res)
	return res
}

// capture ghi nhớ cookie phiên và csrf từ phản hồi login/me.
func (c *Client) capture(r *Resp) {
	for _, ck := range (&http.Response{Header: r.Header}).Cookies() {
		if ck.Name == server.SessionCookie {
			if ck.MaxAge < 0 || ck.Value == "" {
				c.Cookie, c.CSRF = nil, ""
			} else {
				c.Cookie = ck
			}
		}
	}
	var v struct{ CSRF string }
	if r.Code == 200 && json.Unmarshal(r.Body, &v) == nil && v.CSRF != "" {
		c.CSRF = v.CSRF
	}
}

// AuditRows trả các dòng audit_log theo action (action rỗng = tất cả), cũ trước.
func (e *Env) AuditRows(action string) []map[string]string {
	e.T.Helper()
	rows, err := e.Pool.Query(e.Ctx, `SELECT coalesce(actor,''), coalesce(actor_role,''), action, coalesce(object,''), result
		FROM audit_log WHERE $1='' OR action=$1 ORDER BY audit_id`, action)
	if err != nil {
		e.T.Fatal(err)
	}
	defer rows.Close()
	var out []map[string]string
	for rows.Next() {
		var a, r, ac, o, res string
		if err := rows.Scan(&a, &r, &ac, &o, &res); err != nil {
			e.T.Fatal(err)
		}
		out = append(out, map[string]string{"actor": a, "role": r, "action": ac, "object": o, "result": res})
	}
	return out
}
