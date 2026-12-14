package server

import (
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// big là thân JSON đủ lớn để được nén.
var big = `{"rows":"` + strings.Repeat("abcdefgh", 400) + `"}`

func serve(ct, ae, body string) *httptest.ResponseRecorder {
	h := withGzip(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", ct)
		_, _ = w.Write([]byte(body))
	}))
	r := httptest.NewRequest("GET", "/", nil)
	if ae != "" {
		r.Header.Set("Accept-Encoding", ae)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

// TestGzipJSON: JSON lớn được nén và giải ra đúng nội dung.
func TestGzipJSON(t *testing.T) {
	rec := serve("application/json", "gzip", big)
	if rec.Header().Get("Content-Encoding") != "gzip" {
		t.Fatal("không nén")
	}
	zr, err := gzip.NewReader(rec.Body)
	if err != nil {
		t.Fatal(err)
	}
	out, _ := io.ReadAll(zr)
	if string(out) != big {
		t.Fatal("nội dung sai")
	}
}

// TestGzipSkips: không nén khi client không xin, hoặc kiểu nhị phân.
func TestGzipSkips(t *testing.T) {
	if serve("application/json", "", big).Header().Get("Content-Encoding") != "" {
		t.Fatal("nén dù client không xin")
	}
	if serve("image/png", "gzip", big).Header().Get("Content-Encoding") != "" {
		t.Fatal("nén ảnh")
	}
}

// TestStaticCacheControl: vendor cache dài, còn lại no-cache.
func TestStaticCacheControl(t *testing.T) {
	if staticCacheControl("/vendor/vue.js") == "no-cache" || staticCacheControl("/js/app.js") != "no-cache" {
		t.Fatal("sai chính sách cache")
	}
}
