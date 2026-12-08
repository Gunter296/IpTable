package server_test

import (
	"net/http"
	"strings"
	"testing"

	"itablev2/engine/internal/web/server"
	"itablev2/engine/internal/web/webtest"
)

const pw = "Correct-Horse-9"

// addProbeRoutes đăng ký route thử: ghi (admin, audit) và đọc (viewer).
func addProbeRoutes(e *webtest.Env) {
	e.Srv.Handle("POST /api/probe/write", server.Route{MinRole: server.RoleAdmin, Action: "create_exception"},
		func(w http.ResponseWriter, r *http.Request) { server.WriteJSON(w, 200, map[string]bool{"ok": true}) })
	e.Srv.Handle("GET /api/probe/read", server.Route{MinRole: server.RoleViewer},
		func(w http.ResponseWriter, r *http.Request) { server.WriteJSON(w, 200, map[string]bool{"ok": true}) })
	e.Srv.Handle("POST /api/probe/fail", server.Route{MinRole: server.RoleOperator, Action: "requeue_files"},
		func(w http.ResponseWriter, r *http.Request) { server.WriteError(w, 409, "x", "y") })
}

// TestViewerWriteDenied (Review Focus 1): viewer gọi API ghi → 403 forbidden + audit denied.
func TestViewerWriteDenied(t *testing.T) {
	e := webtest.New(t)
	addProbeRoutes(e)
	e.AddUser("vic", pw, "viewer", false)
	c := e.Login("vic", pw)
	r := c.Do("POST", "/api/probe/write", map[string]any{})
	if r.Code != 403 || r.ErrCode() != "forbidden" {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	rows := e.AuditRows("create_exception")
	if len(rows) != 1 || rows[0]["result"] != "denied" || rows[0]["actor"] != "vic" {
		t.Fatalf("%v", rows)
	}
	if !strings.Contains(string(r.Body), "Thao tác yêu cầu quyền tối thiểu 'admin'.") {
		t.Fatalf("message: %s", r.Body)
	}
	if r := c.Do("GET", "/api/probe/read", nil); r.Code != 200 {
		t.Fatalf("viewer đọc: %d", r.Code)
	}
}

// TestAuditOneRowPerWrite: thành công ghi ok, lỗi handler ghi error, mỗi lệnh đúng một dòng.
func TestAuditOneRowPerWrite(t *testing.T) {
	e := webtest.New(t)
	addProbeRoutes(e)
	e.AddUser("adm", pw, "admin", false)
	c := e.Login("adm", pw)
	c.Do("POST", "/api/probe/write", nil)
	c.Do("POST", "/api/probe/fail", nil)
	a, b := e.AuditRows("create_exception"), e.AuditRows("requeue_files")
	if len(a) != 1 || a[0]["result"] != "ok" || len(b) != 1 || b[0]["result"] != "error" {
		t.Fatalf("%v %v", a, b)
	}
}

// TestCSRFRequired: POST thiếu/sai header → 403 csrf_invalid; POST /api/login không cần.
func TestCSRFRequired(t *testing.T) {
	e := webtest.New(t)
	addProbeRoutes(e)
	e.AddUser("adm", pw, "admin", false)
	c := e.Login("adm", pw)
	good := c.CSRF
	c.CSRF = ""
	if r := c.Do("POST", "/api/probe/write", nil); r.Code != 403 || r.ErrCode() != "csrf_invalid" {
		t.Fatalf("thiếu: %d %s", r.Code, r.Body)
	}
	c.CSRF = "sai"
	if r := c.Do("POST", "/api/probe/write", nil); r.Code != 403 || r.ErrCode() != "csrf_invalid" {
		t.Fatalf("sai: %d", r.Code)
	}
	c.CSRF = good
	if r := c.Do("POST", "/api/probe/write", nil); r.Code != 200 {
		t.Fatalf("đúng: %d %s", r.Code, r.Body)
	}
	if r := e.Anon().Do("POST", "/api/login", map[string]string{"username": "adm", "password": pw}); r.Code != 200 {
		t.Fatalf("login không cần CSRF: %d", r.Code)
	}
}

// TestUnauthenticated401: không phiên → 401 unauthorized.
func TestUnauthenticated401(t *testing.T) {
	e := webtest.New(t)
	addProbeRoutes(e)
	if r := e.Anon().Do("GET", "/api/probe/read", nil); r.Code != 401 || r.ErrCode() != "unauthorized" {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
}

// TestBodyLimit: thân quá 1 MiB bị từ chối.
func TestBodyLimit(t *testing.T) {
	e := webtest.New(t)
	big := strings.Repeat("a", 2<<20)
	r := e.Anon().Do("POST", "/api/login", map[string]string{"username": big, "password": "x"})
	if r.Code != 400 && r.Code != 413 {
		t.Fatalf("%d", r.Code)
	}
}
