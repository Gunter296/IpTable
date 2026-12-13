package auth_test

import (
	"encoding/csv"
	"fmt"
	"strings"
	"testing"
	"time"

	"itablev2/engine/internal/web/auth"
	"itablev2/engine/internal/web/contract"
	"itablev2/engine/internal/web/webtest"
)

// adminSetup tạo env với admin duy nhất "adm", operator "opr", viewer "vic".
func adminSetup(t *testing.T) (*webtest.Env, *webtest.Client) {
	e := webtest.New(t)
	e.AddUser("adm", pw, "admin", false)
	e.AddUser("opr", pw, "operator", false)
	e.AddUser("vic", pw, "viewer", false)
	return e, e.Login("adm", pw)
}

// createdUser là phản hồi tạo user.
type createdUser struct {
	User struct {
		ID, Username, Role, Status string
		MustChange                 bool `json:"must_change"`
	}
	TempPassword string `json:"temp_password"`
}

// create gọi POST /api/users.
func create(t *testing.T, c *webtest.Client, name, role string) (createdUser, *webtest.Resp) {
	r := c.Do("POST", "/api/users", map[string]string{"username": name, "full_name": "Người " + name, "role": role})
	var u createdUser
	r.JSON(t, &u)
	return u, r
}

// TestUsersAdminOnly: chỉ admin gọi được API tài khoản; GET trả mảng không có mật khẩu.
func TestUsersAdminOnly(t *testing.T) {
	e, a := adminSetup(t)
	for _, who := range []string{"opr", "vic"} {
		c := e.Login(who, pw)
		if r := c.Do("GET", "/api/users", nil); r.Code != 403 {
			t.Fatalf("%s GET: %d", who, r.Code)
		}
		if r := c.Do("POST", "/api/users", map[string]string{"username": "x", "role": "viewer"}); r.Code != 403 {
			t.Fatalf("%s POST: %d", who, r.Code)
		}
	}
	r := a.Do("GET", "/api/users", nil)
	contract.AssertShape(t, "GET /api/users", r.Body)
	if strings.Contains(string(r.Body), "password") || strings.Contains(string(r.Body), "argon2") {
		t.Fatalf("lộ mật khẩu/hash: %s", r.Body)
	}
	var us []map[string]any
	r.JSON(t, &us)
	if len(us) != 3 {
		t.Fatalf("%d", len(us))
	}
}

// TestCreateUserAndTempPasswordOnce: tạo user → mật khẩu tạm ≥12 ký tự, dùng đăng nhập được, phải đổi; không bao giờ lộ lại.
func TestCreateUserAndTempPasswordOnce(t *testing.T) {
	e, a := adminSetup(t)
	u, r := create(t, a, "bob", "viewer")
	contract.AssertShape(t, "POST /api/users", r.Body)
	if r.Code != 200 || len(u.TempPassword) < 12 || !u.User.MustChange || u.User.Status != "must_change" || u.User.Role != "viewer" {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	var h string
	var exp time.Time
	_ = e.Pool.QueryRow(e.Ctx, `SELECT password_hash, temp_expires_at FROM web_user WHERE username='bob'`).Scan(&h, &exp)
	if h == u.TempPassword || !strings.HasPrefix(h, "$argon2id$") || exp.Sub(e.Clock.Now()) < 71*time.Hour {
		t.Fatalf("hash=%q exp=%v", h, exp)
	}
	bob := e.Anon()
	if lr := bob.Do("POST", "/api/login", map[string]string{"username": "bob", "password": u.TempPassword}); lr.Code != 200 {
		t.Fatalf("login bằng mật khẩu tạm: %d %s", lr.Code, lr.Body)
	}
	if g := a.Do("GET", "/api/users", nil); strings.Contains(string(g.Body), u.TempPassword) {
		t.Fatal("GET /api/users lộ mật khẩu tạm")
	}
	for _, row := range e.AuditRows("") {
		if strings.Contains(row["object"], u.TempPassword) {
			t.Fatal("audit chứa mật khẩu tạm")
		}
	}
	if rows := e.AuditRows("create_user"); len(rows) != 1 || rows[0]["object"] != "user:bob" {
		t.Fatalf("%v", rows)
	}
	u2, _ := create(t, a, "carol", "viewer")
	if u2.TempPassword == u.TempPassword {
		t.Fatal("mật khẩu tạm trùng nhau")
	}
}

// TestCreateUserValidation: username rỗng/sai ký tự/dài/trùng và role lạ bị từ chối.
func TestCreateUserValidation(t *testing.T) {
	_, a := adminSetup(t)
	for _, name := range []string{"", "  ", "a b", "x;drop", "../etc", strings.Repeat("a", 65), "tên-có-dấu"} {
		if _, r := create(t, a, name, "viewer"); r.Code != 400 || r.ErrCode() != "invalid_user" {
			t.Fatalf("%q: %d %s", name, r.Code, r.Body)
		}
	}
	if _, r := create(t, a, "adm", "viewer"); r.Code != 409 || r.ErrCode() != "username_taken" {
		t.Fatalf("trùng: %d %s", r.Code, r.Body)
	}
	if _, r := create(t, a, "dave", "root"); r.Code != 400 || r.ErrCode() != "validation_error" {
		t.Fatalf("role: %d %s", r.Code, r.Body)
	}
}

// TestPatchUser: đổi vai trò/khoá; khoá thì phiên bị thu hồi và không đăng nhập được; 404 khi lạ.
func TestPatchUser(t *testing.T) {
	e, a := adminSetup(t)
	opr := e.Login("opr", pw)
	id := fmt.Sprintf("u%d", userID(t, e, "opr"))
	r := a.Do("PATCH", "/api/users/"+id, map[string]any{"role": "viewer"})
	contract.AssertShape(t, "PATCH /api/users/{id}", r.Body)
	if r.Code != 200 {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	r = a.Do("PATCH", "/api/users/"+id, map[string]any{"disabled": true})
	var out struct{ User struct{ Status string } }
	r.JSON(t, &out)
	if r.Code != 200 || out.User.Status != "disabled" {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	if g := opr.Do("GET", "/api/me", nil); g.Code != 401 {
		t.Fatalf("phiên phải bị thu hồi: %d", g.Code)
	}
	if lr := e.Anon().Do("POST", "/api/login", map[string]string{"username": "opr", "password": pw}); lr.Code == 200 {
		t.Fatal("user bị khoá vẫn đăng nhập được")
	}
	if r := a.Do("PATCH", "/api/users/u9999", map[string]any{"role": "viewer"}); r.Code != 404 {
		t.Fatalf("%d", r.Code)
	}
	if r := a.Do("PATCH", "/api/users/zzz", map[string]any{"role": "viewer"}); r.Code != 404 {
		t.Fatalf("%d", r.Code)
	}
	if r := a.Do("PATCH", "/api/users/"+id, map[string]any{"role": "root"}); r.Code != 400 {
		t.Fatalf("role lạ: %d", r.Code)
	}
}

// userID tra user_id theo tên.
func userID(t *testing.T, e *webtest.Env, name string) int64 {
	var id int64
	if err := e.Pool.QueryRow(e.Ctx, `SELECT user_id FROM web_user WHERE username=$1`, name).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// TestLastAdminProtected: admin hoạt động cuối không bị hạ vai trò hoặc khoá; có admin thứ hai thì được.
func TestLastAdminProtected(t *testing.T) {
	e, a := adminSetup(t)
	id := fmt.Sprintf("u%d", userID(t, e, "adm"))
	for _, body := range []map[string]any{{"role": "viewer"}, {"disabled": true}} {
		r := a.Do("PATCH", "/api/users/"+id, body)
		if r.Code != 409 || r.ErrCode() != "last_admin" {
			t.Fatalf("%v: %d %s", body, r.Code, r.Body)
		}
	}
	rows := e.AuditRows("update_user")
	if len(rows) != 2 || rows[0]["result"] != "error" || !strings.Contains(rows[0]["object"], "last_admin_guard") {
		t.Fatalf("%v", rows)
	}
	e.AddUser("adm2", pw, "admin", false)
	if r := a.Do("PATCH", "/api/users/"+id, map[string]any{"role": "operator"}); r.Code != 200 {
		t.Fatalf("có admin thứ hai: %d %s", r.Code, r.Body)
	}
}

// TestResetPasswordAndUnlock: reset sinh mật khẩu mới, thu hồi phiên, đòi đổi; unlock xoá khoá.
func TestResetPasswordAndUnlock(t *testing.T) {
	e, a := adminSetup(t)
	opr := e.Login("opr", pw)
	id := fmt.Sprintf("u%d", userID(t, e, "opr"))
	r := a.Do("POST", "/api/users/"+id+"/reset-password", nil)
	contract.AssertShape(t, "POST /api/users/{id}/reset-password", r.Body)
	var out struct {
		TempPassword string `json:"temp_password"`
	}
	r.JSON(t, &out)
	if r.Code != 200 || len(out.TempPassword) < 12 {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	if g := opr.Do("GET", "/api/me", nil); g.Code != 401 {
		t.Fatalf("phiên cũ phải bị thu hồi: %d", g.Code)
	}
	if lr := e.Anon().Do("POST", "/api/login", map[string]string{"username": "opr", "password": pw}); lr.Code == 200 {
		t.Fatal("mật khẩu cũ vẫn dùng được")
	}
	if lr := e.Anon().Do("POST", "/api/login", map[string]string{"username": "opr", "password": out.TempPassword}); lr.Code != 200 {
		t.Fatalf("mật khẩu tạm: %d", lr.Code)
	}
	// khoá do sai nhiều lần rồi mở khoá
	for i := 0; i < 10; i++ {
		e.Anon().Do("POST", "/api/login", map[string]string{"username": "vic", "password": "sai-sai-sai-sai"})
	}
	vid := fmt.Sprintf("u%d", userID(t, e, "vic"))
	ur := a.Do("POST", "/api/users/"+vid+"/unlock", nil)
	contract.AssertShape(t, "POST /api/users/{id}/unlock", ur.Body)
	var uo struct{ User struct{ Status string } }
	ur.JSON(t, &uo)
	if ur.Code != 200 || uo.User.Status != "active" {
		t.Fatalf("%d %s", ur.Code, ur.Body)
	}
	if lr := e.Anon().Do("POST", "/api/login", map[string]string{"username": "vic", "password": pw}); lr.Code != 200 {
		t.Fatalf("sau mở khoá: %d", lr.Code)
	}
	if r := a.Do("POST", "/api/users/u9999/reset-password", nil); r.Code != 404 {
		t.Fatalf("%d", r.Code)
	}
}

// TestUserStatusField: khoá còn 12 phút → status temp_locked, locked_minutes 12.
func TestUserStatusField(t *testing.T) {
	e, a := adminSetup(t)
	_, err := e.Pool.Exec(e.Ctx, `UPDATE web_user SET locked_until=$1 WHERE username='vic'`, e.Clock.Now().Add(12*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	var us []struct {
		Username, Status string
		LockedMinutes    int `json:"locked_minutes"`
	}
	a.Do("GET", "/api/users", nil).JSON(t, &us)
	found := false
	for _, u := range us {
		if u.Username == "vic" {
			found = u.Status == "temp_locked" && u.LockedMinutes == 12
		}
	}
	if !found {
		t.Fatalf("%+v", us)
	}
	_ = auth.MinPasswordLen
}

// seedAudit chèn các dòng audit mẫu với thời điểm khác nhau.
func seedAudit(t *testing.T, e *webtest.Env) {
	_, err := e.Pool.Exec(e.Ctx, `INSERT INTO audit_log(at,actor,actor_role,action,object,result,ip) VALUES
 ('2026-12-01 03:00+00','alice','admin','login','','ok','10.0.0.1'),
 ('2026-12-02 03:00+00','bob','operator','requeue_files','batch:B-1 (2 files)','ok','10.0.0.2'),
 ('2026-12-03 03:00+00','bob','operator','force_close_batch','batch:B-2','error','10.0.0.2'),
 ('2026-12-04 03:00+00','eve','viewer','reveal_secret','host:web-a/ssh_key:1','denied','10.0.0.3'),
 ('2026-12-05 03:00+00','mallory','viewer','login','=HYPERLINK("http://x")','error','10.0.0.4')`)
	if err != nil {
		t.Fatal(err)
	}
}

// auditList gọi GET /api/audit.
func auditList(t *testing.T, c *webtest.Client, q string) (items []map[string]any, total int, size int) {
	r := c.Do("GET", "/api/audit"+q, nil)
	var p struct {
		Items    []map[string]any
		Total    int
		PageSize int `json:"page_size"`
	}
	r.JSON(t, &p)
	if r.Code != 200 {
		t.Fatalf("%s: %d %s", q, r.Code, r.Body)
	}
	return p.Items, p.Total, p.PageSize
}

// TestAuditFilters: lọc theo actor (chứa), action, result, object (chứa), khoảng ngày; mặc định 15/trang; admin only.
func TestAuditFilters(t *testing.T) {
	e, a := adminSetup(t)
	seedAudit(t, e)
	r := a.Do("GET", "/api/audit", nil)
	contract.AssertShape(t, "GET /api/audit", r.Body)
	_, total, size := auditList(t, a, "")
	if size != 15 || total < 5 {
		t.Fatalf("%d %d", size, total)
	}
	cases := map[string]int{
		"?actor=bo": 2,
		"?action=login&result=ok&from=2026-12-01&to=2026-12-01": 1,
		"?result=denied":                 1,
		"?object=B-2":                    1,
		"?from=2026-12-02&to=2026-12-03": 2,
		"?actor=bo&page_size=1":          1,
	}
	for q, want := range cases {
		items, total, _ := auditList(t, a, q)
		if (q == "?actor=bo&page_size=1" && (len(items) != 1 || total != 2)) || (q != "?actor=bo&page_size=1" && total != want) {
			t.Fatalf("%s: total=%d items=%d", q, total, len(items))
		}
	}
	items, _, _ := auditList(t, a, "?actor=bob")
	if items[0]["id"] == nil || !strings.HasPrefix(items[0]["id"].(string), "AU-") || items[0]["role"] != "operator" {
		t.Fatalf("%v", items[0])
	}
	if r := a.Do("GET", "/api/audit?from=khong-phai-ngay", nil); r.Code != 400 {
		t.Fatalf("from sai: %d", r.Code)
	}
	if r := a.Do("GET", "/api/audit?result=zzz", nil); r.Code != 400 {
		t.Fatalf("result sai: %d", r.Code)
	}
	if r := e.Login("opr", pw).Do("GET", "/api/audit", nil); r.Code != 403 {
		t.Fatalf("operator: %d", r.Code)
	}
}

// TestCSVExport: trả text/csv đủ cột theo bộ lọc, chặn công thức Excel, ghi audit export_audit_csv.
func TestCSVExport(t *testing.T) {
	e, a := adminSetup(t)
	seedAudit(t, e)
	r := a.Do("POST", "/api/audit/export", map[string]string{"result": "error"})
	if r.Code != 200 || !strings.HasPrefix(r.Header.Get("Content-Type"), "text/csv") {
		t.Fatalf("%d %v", r.Code, r.Header)
	}
	rows, err := csv.NewReader(strings.NewReader(string(r.Body))).ReadAll()
	if err != nil || strings.Join(rows[0], ",") != "at,actor,role,action,object,result,ip" || len(rows) != 3 {
		t.Fatalf("%v %v", err, rows)
	}
	for _, row := range rows[1:] {
		if strings.HasPrefix(row[4], "=") {
			t.Fatalf("CSV injection: %q", row[4])
		}
	}
	if !strings.Contains(string(r.Body), "'=HYPERLINK") {
		t.Fatalf("công thức phải được vô hiệu hoá bằng dấu nháy: %s", r.Body)
	}
	if got := e.AuditRows("export_audit_csv"); len(got) != 1 || got[0]["result"] != "ok" {
		t.Fatalf("%v", got)
	}
}

// TestCSVExportLimit: quá 100.000 dòng → 400 too_many_rows và vẫn ghi audit lỗi.
func TestCSVExportLimit(t *testing.T) {
	e, a := adminSetup(t)
	if _, err := e.Pool.Exec(e.Ctx, `INSERT INTO audit_log(actor,action,result) SELECT 'x','bulk','ok' FROM generate_series(1,100001)`); err != nil {
		t.Fatal(err)
	}
	r := a.Do("POST", "/api/audit/export", map[string]string{"action": "bulk"})
	if r.Code != 400 || r.ErrCode() != "too_many_rows" {
		t.Fatalf("%d %.200s", r.Code, r.Body)
	}
	if got := e.AuditRows("export_audit_csv"); len(got) != 1 || got[0]["result"] != "error" {
		t.Fatalf("%v", got)
	}
	if r := a.Do("POST", "/api/audit/export", map[string]string{"action": "login"}); r.Code != 200 {
		t.Fatalf("dưới ngưỡng: %d", r.Code)
	}
}
