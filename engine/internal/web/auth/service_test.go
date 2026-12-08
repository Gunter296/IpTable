package auth_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"itablev2/engine/internal/web/auth"
	"itablev2/engine/internal/web/contract"
	"itablev2/engine/internal/web/server"
	"itablev2/engine/internal/web/webtest"
)

const pw = "Correct-Horse-9"

// TestPasswordHashArgon2id kiểm tra định dạng, salt khác nhau và verify.
func TestPasswordHashArgon2id(t *testing.T) {
	a, _ := auth.HashPassword(pw)
	b, _ := auth.HashPassword(pw)
	if !strings.HasPrefix(a, "$argon2id$") || a == b {
		t.Fatalf("hash %q %q", a, b)
	}
	if !auth.VerifyPassword(pw, a) || auth.VerifyPassword("sai", a) || auth.VerifyPassword(pw, "garbage") {
		t.Fatal("verify")
	}
}

// TestTempPasswordRandom kiểm tra mật khẩu tạm đủ dài và khác nhau.
func TestTempPasswordRandom(t *testing.T) {
	a, _ := auth.GenerateTempPassword(16)
	b, _ := auth.GenerateTempPassword(16)
	if len(a) != 16 || a == b {
		t.Fatal(a, b)
	}
	if _, err := auth.GenerateTempPassword(8); err == nil {
		t.Fatal("phải từ chối < 12")
	}
}

// TestLockAfter10Fails: 10 lần sai → lần 11 đúng mật khẩu nhận 423; sau 15 phút vào được; đúng thì đặt lại bộ đếm.
func TestLockAfter10Fails(t *testing.T) {
	e := webtest.New(t)
	e.AddUser("alice", pw, "viewer", false)
	c := e.Anon()
	for i := 0; i < 10; i++ {
		if r := c.Do("POST", "/api/login", map[string]string{"username": "alice", "password": "x"}); r.Code != 401 {
			t.Fatalf("lần %d: %d", i, r.Code)
		}
	}
	r := c.Do("POST", "/api/login", map[string]string{"username": "alice", "password": pw})
	if r.Code != 423 || r.ErrCode() != "account_locked" {
		t.Fatalf("lần 11: %d %s", r.Code, r.Body)
	}
	e.Clock.Advance(16 * time.Minute)
	if r := c.Do("POST", "/api/login", map[string]string{"username": "alice", "password": pw}); r.Code != 200 {
		t.Fatalf("sau mở khoá: %d %s", r.Code, r.Body)
	}
	for i := 0; i < 9; i++ {
		c.Do("POST", "/api/login", map[string]string{"username": "alice", "password": "x"})
	}
	if r := c.Do("POST", "/api/login", map[string]string{"username": "alice", "password": pw}); r.Code != 200 {
		t.Fatalf("bộ đếm phải reset sau đăng nhập đúng: %d", r.Code)
	}
}

// TestGenericErrorMessage: sai user và sai mật khẩu cùng message.
func TestGenericErrorMessage(t *testing.T) {
	e := webtest.New(t)
	e.AddUser("alice", pw, "viewer", false)
	c := e.Anon()
	a := c.Do("POST", "/api/login", map[string]string{"username": "ghost", "password": "x"})
	b := c.Do("POST", "/api/login", map[string]string{"username": "alice", "password": "x"})
	if a.Code != 401 || string(a.Body) != string(b.Body) || !strings.Contains(string(a.Body), "Sai tên đăng nhập hoặc mật khẩu") {
		t.Fatalf("%s | %s", a.Body, b.Body)
	}
}

// TestSessionSlides8h: phiên trượt 8 giờ, hết hạn nếu không dùng.
func TestSessionSlides8h(t *testing.T) {
	e := webtest.New(t)
	e.AddUser("alice", pw, "viewer", false)
	c := e.Login("alice", pw)
	e.Clock.Advance(7 * time.Hour)
	if r := c.Do("GET", "/api/me", nil); r.Code != 200 {
		t.Fatal("7h phải còn", r.Code)
	}
	e.Clock.Advance(7 * time.Hour)
	if r := c.Do("GET", "/api/me", nil); r.Code != 200 {
		t.Fatal("trượt: phải còn", r.Code)
	}
	e.Clock.Advance(9 * time.Hour)
	if r := c.Do("GET", "/api/me", nil); r.Code != 401 || r.ErrCode() != "unauthorized" {
		t.Fatalf("hết hạn: %d", r.Code)
	}
}

// TestSessionCookieFlags: HttpOnly, SameSite=Strict; token phiên không lưu thô trong DB.
func TestSessionCookieFlags(t *testing.T) {
	e := webtest.New(t)
	e.AddUser("alice", pw, "viewer", false)
	c := e.Login("alice", pw)
	if !c.Cookie.HttpOnly || c.Cookie.SameSite != 3 /* Strict */ {
		t.Fatalf("cookie %+v", c.Cookie)
	}
	var n int
	_ = e.Pool.QueryRow(e.Ctx, `SELECT count(*) FROM web_session WHERE session_id=$1`, c.Cookie.Value).Scan(&n)
	if n != 0 {
		t.Fatal("DB lưu token thô")
	}
}

// TestMustChangeBlocks: user must_change bị chặn mọi API trừ me, đổi mật khẩu, logout.
func TestMustChangeBlocks(t *testing.T) {
	e := webtest.New(t)
	e.AddUser("bob", "Temp-Passw0rd-xx", "operator", true)
	e.Srv.Handle("GET /api/probe", server.Route{MinRole: server.RoleViewer},
		func(w http.ResponseWriter, r *http.Request) { server.WriteJSON(w, 200, map[string]bool{"ok": true}) })
	c := e.Login("bob", "Temp-Passw0rd-xx")
	if r := c.Do("GET", "/api/probe", nil); r.Code != 403 || r.ErrCode() != "must_change_password" {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	if r := c.Do("GET", "/api/me", nil); r.Code != 200 {
		t.Fatal("me phải được", r.Code)
	}
	if r := c.Do("POST", "/api/me/password", map[string]string{"old_password": "Temp-Passw0rd-xx", "new_password": "short"}); r.Code != 400 || r.ErrCode() != "weak_password" {
		t.Fatalf("weak: %d %s", r.Code, r.Body)
	}
	if r := c.Do("POST", "/api/me/password", map[string]string{"old_password": "Temp-Passw0rd-xx", "new_password": "A-Brand-New-Pass-1"}); r.Code != 200 {
		t.Fatalf("đổi: %d %s", r.Code, r.Body)
	}
	if r := c.Do("GET", "/api/probe", nil); r.Code != 200 {
		t.Fatal("phải mở sau khi đổi")
	}
}

// TestChangePasswordWrongOld: mật khẩu cũ sai bị từ chối và phiên khác bị thu hồi khi đổi thành công.
func TestChangePasswordWrongOld(t *testing.T) {
	e := webtest.New(t)
	e.AddUser("alice", pw, "viewer", false)
	c1, c2 := e.Login("alice", pw), e.Login("alice", pw)
	if r := c1.Do("POST", "/api/me/password", map[string]string{"old_password": "nope", "new_password": "A-Brand-New-Pass-1"}); r.Code != 400 || r.ErrCode() != "bad_credentials" {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	c1.Do("POST", "/api/me/password", map[string]string{"old_password": pw, "new_password": "A-Brand-New-Pass-1"})
	if r := c2.Do("GET", "/api/me", nil); r.Code != 401 {
		t.Fatalf("phiên khác phải bị thu hồi: %d", r.Code)
	}
	if r := c1.Do("GET", "/api/me", nil); r.Code != 200 {
		t.Fatalf("phiên hiện tại phải còn: %d", r.Code)
	}
}

// TestTempPasswordExpiry: mật khẩu tạm quá 72 giờ không dùng được.
func TestTempPasswordExpiry(t *testing.T) {
	e := webtest.New(t)
	id := e.AddUser("bob", "Temp-Passw0rd-xx", "viewer", true)
	_, _ = e.Pool.Exec(e.Ctx, `UPDATE web_user SET temp_expires_at=$2 WHERE user_id=$1`, id, e.Clock.Now().Add(72*time.Hour))
	e.Clock.Advance(73 * time.Hour)
	r := e.Anon().Do("POST", "/api/login", map[string]string{"username": "bob", "password": "Temp-Passw0rd-xx"})
	if r.Code != 401 || r.ErrCode() != "temp_expired" {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
}

// TestLogoutInvalidates: đăng xuất xoá phiên.
func TestLogoutInvalidates(t *testing.T) {
	e := webtest.New(t)
	e.AddUser("alice", pw, "viewer", false)
	c := e.Login("alice", pw)
	old := *c.Cookie
	if r := c.Do("POST", "/api/logout", nil); r.Code != 200 {
		t.Fatal(r.Code)
	}
	c.Cookie = &old
	if r := c.Do("GET", "/api/me", nil); r.Code != 401 {
		t.Fatalf("phiên cũ phải vô hiệu: %d", r.Code)
	}
}

// TestRecentLoginsAndContract: me trả 10 lần gần nhất; hợp đồng login/me.
func TestRecentLoginsAndContract(t *testing.T) {
	e := webtest.New(t)
	e.AddUser("alice", pw, "viewer", false)
	c := e.Anon()
	c.Do("POST", "/api/login", map[string]string{"username": "alice", "password": "bad"})
	r := c.Do("POST", "/api/login", map[string]string{"username": "alice", "password": pw})
	contract.AssertShape(t, "POST /api/login", r.Body)
	me := c.Do("GET", "/api/me", nil)
	contract.AssertShape(t, "GET /api/me", me.Body)
	var m struct {
		Recent []struct{ Result string } `json:"recent_logins"`
	}
	me.JSON(t, &m)
	if len(m.Recent) != 2 {
		t.Fatalf("recent=%d", len(m.Recent))
	}
}

// TestLoginAudited: ok khi thành công, error khi sai/khoá; không ghi mật khẩu.
func TestLoginAudited(t *testing.T) {
	e := webtest.New(t)
	e.AddUser("alice", pw, "viewer", false)
	c := e.Anon()
	c.Do("POST", "/api/login", map[string]string{"username": "alice", "password": "wrong-pass-123"})
	c.Do("POST", "/api/login", map[string]string{"username": "alice", "password": pw})
	rows := e.AuditRows("login")
	if len(rows) != 2 || rows[0]["result"] != "error" || rows[1]["result"] != "ok" || rows[1]["actor"] != "alice" {
		t.Fatalf("%v", rows)
	}
	var dump string
	_ = e.Pool.QueryRow(e.Ctx, `SELECT string_agg(coalesce(object,'')||coalesce(detail::text,''),'') FROM audit_log`).Scan(&dump)
	if strings.Contains(dump, "wrong-pass-123") || strings.Contains(dump, pw) {
		t.Fatal("audit chứa mật khẩu")
	}
}

// TestBootstrapAdmin: bảng rỗng → tạo admin must_change, mật khẩu ngẫu nhiên hoặc từ env; không tạo lần hai.
func TestBootstrapAdmin(t *testing.T) {
	e := webtest.New(t)
	svc := &auth.Service{Store: &auth.Store{Pool: e.Pool}, Cfg: e.Srv.Cfg, Now: e.Clock.Now}
	gen, created, err := svc.Bootstrap(e.Ctx, "admin", "")
	if err != nil || !created || len(gen) < 16 {
		t.Fatalf("%q %v %v", gen, created, err)
	}
	if _, created, _ := svc.Bootstrap(e.Ctx, "admin2", ""); created {
		t.Fatal("không được tạo khi đã có user")
	}
	var must bool
	_ = e.Pool.QueryRow(e.Ctx, `SELECT must_change FROM web_user WHERE username='admin'`).Scan(&must)
	if !must {
		t.Fatal("phải bắt đổi mật khẩu")
	}
	if r := e.Anon().Do("POST", "/api/login", map[string]string{"username": "admin", "password": gen}); r.Code != 200 {
		t.Fatalf("login bằng mật khẩu sinh: %d", r.Code)
	}
}
