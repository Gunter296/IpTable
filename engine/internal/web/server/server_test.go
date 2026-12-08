package server_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/fstest"
	"time"

	"itablev2/engine/internal/db/testdb"
	"itablev2/engine/internal/web/server"
)

// newTestServer dựng server với StaticFS giả và DB test.
func newTestServer(t *testing.T) *server.Server {
	t.Helper()
	pool := testdb.New(t)
	fs := fstest.MapFS{
		"index.html":       {Data: []byte("<html>itable</html>")},
		"js/mock-api.js":   {Data: []byte("x")},
		"js/mock-data.js":  {Data: []byte("x")},
		"js/api-client.js": {Data: []byte("y")},
	}
	return server.New(server.Config{StaticFS: fs}, server.Deps{Pool: pool})
}

// TestStaticServesIndex kiểm tra "/" và endpoint không tồn tại.
func TestStaticServesIndex(t *testing.T) {
	s := newTestServer(t)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	if rec.Code != 200 || rec.Body.String() != "<html>itable</html>" {
		t.Fatalf("index: %d %q", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest("GET", "/api/unknown", nil))
	var e struct {
		Error struct{ Code, Message string }
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &e)
	if rec.Code != 404 || e.Error.Code != "not_found" || e.Error.Message != "Endpoint không tồn tại: GET /api/unknown" {
		t.Fatalf("404: %d %s", rec.Code, rec.Body.String())
	}
}

// TestMockFilesNotServed kiểm tra mock không bao giờ được phục vụ.
func TestMockFilesNotServed(t *testing.T) {
	s := newTestServer(t)
	for _, p := range []string{"/js/mock-api.js", "/js/mock-data.js"} {
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, httptest.NewRequest("GET", p, nil))
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s: %d", p, rec.Code)
		}
	}
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest("GET", "/js/api-client.js", nil))
	if rec.Code != 200 {
		t.Errorf("api-client: %d", rec.Code)
	}
}

// TestSecurityHeaders kiểm tra header an toàn.
func TestSecurityHeaders(t *testing.T) {
	s := newTestServer(t)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest("GET", "/", nil))
	for _, h := range []string{"X-Content-Type-Options", "X-Frame-Options", "Content-Security-Policy", "Referrer-Policy"} {
		if rec.Header().Get(h) == "" {
			t.Errorf("thiếu header %s", h)
		}
	}
}

// TestParsePageClamps kiểm tra kẹp page/page_size.
func TestParsePageClamps(t *testing.T) {
	cases := []struct {
		q          string
		page, size int
	}{{"page=0", 1, 10}, {"page_size=500", 1, 200}, {"", 1, 10}, {"page=3&page_size=5", 3, 5}, {"page=abc&page_size=-4", 1, 10}}
	for _, c := range cases {
		p := server.ParsePage(httptest.NewRequest("GET", "/x?"+c.q, nil), 10)
		if p.Page != c.page || p.Size != c.size {
			t.Errorf("%q: %+v", c.q, p)
		}
	}
	if p := (server.Page{Page: 3, Size: 10}); p.Offset() != 20 {
		t.Error("offset")
	}
}

// TestDisplayTime kiểm tra múi giờ Asia/Saigon.
func TestDisplayTime(t *testing.T) {
	got := server.DisplayTime(time.Date(2026, 12, 8, 1, 12, 0, 0, time.UTC))
	if got != "08/12/2026 08:12" {
		t.Fatal(got)
	}
}

// TestHealthz kiểm tra /healthz khi DB lên.
func TestHealthz(t *testing.T) {
	s := newTestServer(t)
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest("GET", "/healthz", nil))
	if rec.Code != 200 {
		t.Fatal(rec.Code)
	}
	_ = context.Background()
}
