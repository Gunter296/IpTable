package server_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"itablev2/engine/internal/web/server"
)

// basePathServer dựng Server không DB với base path cho test.
func basePathServer(base string) *server.Server {
	fs := fstest.MapFS{"index.html": {Data: []byte("<html>itable</html>")}}
	return server.New(server.Config{StaticFS: fs, BasePath: base}, server.Deps{})
}

// serve gửi một GET tới server và trả recorder.
func serve(s *server.Server, path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
	return rec
}

// TestNormalizeBasePath kiểm tra chuẩn hoá và từ chối giá trị sai.
func TestNormalizeBasePath(t *testing.T) {
	ok := map[string]string{"": "", "/": "", "/itable": "/itable", "/itable/": "/itable", "itable": "/itable", "/a/b": "/a/b"}
	for in, want := range ok {
		got, err := server.NormalizeBasePath(in)
		if err != nil || got != want {
			t.Errorf("%q -> %q, %v (want %q)", in, got, err, want)
		}
	}
	for _, bad := range []string{"/a//b", "/a/../b", "/a b", "/a?x", "/a#x", "/a\\b", "//evil.com"} {
		if _, err := server.NormalizeBasePath(bad); err == nil {
			t.Errorf("%q phải bị từ chối", bad)
		}
	}
}

// TestBasePathServesUnderPrefix: có prefix thì trang chủ nằm dưới prefix, ngoài prefix là 404.
func TestBasePathServesUnderPrefix(t *testing.T) {
	s := basePathServer("/itable")
	if r := serve(s, "/itable/"); r.Code != 200 {
		t.Fatalf("/itable/ = %d", r.Code)
	}
	if r := serve(s, "/itable/api/nope"); r.Code != 404 || r.Header().Get("Content-Type") == "" {
		t.Fatalf("api dưới prefix: %d", r.Code)
	}
	if r := serve(s, "/"); r.Code != 404 {
		t.Fatalf("gốc ngoài prefix = %d", r.Code)
	}
	if r := serve(s, "/itablex/"); r.Code != 404 {
		t.Fatalf("prefix giả = %d", r.Code)
	}
}

// TestBasePathRedirectsBare: /itable chuyển sang /itable/ để đường dẫn tương đối hoạt động.
func TestBasePathRedirectsBare(t *testing.T) {
	r := serve(basePathServer("/itable"), "/itable")
	if r.Code != http.StatusMovedPermanently || r.Header().Get("Location") != "/itable/" {
		t.Fatalf("%d %q", r.Code, r.Header().Get("Location"))
	}
}

// TestBasePathEmptyKeepsRoot: không cấu hình thì phục vụ ở gốc như trước.
func TestBasePathEmptyKeepsRoot(t *testing.T) {
	if r := serve(basePathServer(""), "/"); r.Code != 200 {
		t.Fatalf("%d", r.Code)
	}
}

// TestCookiePath: cookie phiên gắn đúng đường dẫn gốc.
func TestCookiePath(t *testing.T) {
	if got := (server.Config{BasePath: "/itable"}).CookiePath(); got != "/itable" {
		t.Fatal(got)
	}
	if got := (server.Config{}).CookiePath(); got != "/" {
		t.Fatal(got)
	}
}

// TestHealthzNoAuthNoLeak: /healthz không cần đăng nhập, không lộ thông tin; DB không có thì 503; dưới prefix cũng đạt được.
func TestHealthzNoAuthNoLeak(t *testing.T) {
	s := basePathServer("/itable")
	for _, p := range []string{"/healthz", "/itable/healthz"} {
		r := serve(s, p)
		if r.Code != 503 {
			t.Fatalf("%s = %d", p, r.Code)
		}
		if b := r.Body.String(); len(b) > 200 || containsAny(b, "postgres", "password", "dsn", "host=") {
			t.Fatalf("lộ thông tin: %s", b)
		}
	}
}

// containsAny báo chuỗi có chứa chuỗi con nào trong danh sách không (không phân biệt hoa thường).
func containsAny(s string, subs ...string) bool {
	s = strings.ToLower(s)
	for _, x := range subs {
		if strings.Contains(s, x) {
			return true
		}
	}
	return false
}
