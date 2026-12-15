package server_test

import (
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"itablev2/engine/internal/web/server"
)

// versionServer dựng Server có UI v1 ở gốc và UI prototype ở thư mục con proto/.
func versionServer(base string) *server.Server {
	fs := fstest.MapFS{
		"index.html":       {Data: []byte("V1")},
		"proto/index.html": {Data: []byte("PROTO")},
	}
	return server.New(server.Config{StaticFS: fs, BasePath: base}, server.Deps{})
}

// TestVersionRouting kiểm tra UI và API của từng phiên bản (D-261).
func TestVersionRouting(t *testing.T) {
	s := versionServer("")
	cases := []struct {
		path, want string
		code       int
	}{
		{"/", "V1", 200},
		{"/v1/", "V1", 200},
		{"/proto/", "PROTO", 200},
		{"/v1", "", 301},
		{"/proto", "", 301},
		{"/v1/api/nope", "/api/nope", 404},
		{"/proto/api/nope", "/api/nope", 404},
		{"/api/nope", "/api/nope", 404},
	}
	for _, c := range cases {
		rec := httptest.NewRecorder()
		s.ServeHTTP(rec, httptest.NewRequest("GET", c.path, nil))
		if rec.Code != c.code || !strings.Contains(rec.Body.String(), c.want) {
			t.Errorf("%s -> %d %q (want %d %q)", c.path, rec.Code, rec.Body.String(), c.code, c.want)
		}
	}
}

// TestVersionWithBasePath kiểm tra phiên bản khi chạy dưới base path.
func TestVersionWithBasePath(t *testing.T) {
	s := versionServer("/itable")
	if rec := serve(s, "/itable/proto/"); rec.Code != 200 || !strings.Contains(rec.Body.String(), "PROTO") {
		t.Errorf("proto dưới base: %d %q", rec.Code, rec.Body.String())
	}
	if rec := serve(s, "/itable/v1/api/nope"); rec.Code != 404 || !strings.Contains(rec.Body.String(), "/api/nope") {
		t.Errorf("api v1 dưới base: %d %q", rec.Code, rec.Body.String())
	}
}
