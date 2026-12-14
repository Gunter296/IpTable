package server

import (
	"compress/gzip"
	"net/http"
	"strconv"
	"strings"
	"sync"
)

// minGzipBytes: phản hồi nhỏ hơn ngưỡng này không đáng nén (chỉ biết khi có Content-Length).
const minGzipBytes = 512

// gzipPool tái dùng gzip.Writer để giảm cấp phát mỗi request.
var gzipPool = sync.Pool{New: func() any { gw, _ := gzip.NewWriterLevel(nil, gzip.DefaultCompression); return gw }}

// compressible cho biết Content-Type có đáng nén không (văn bản, JSON, JS, CSS, SVG).
func compressible(ct string) bool {
	ct = strings.ToLower(ct)
	for _, p := range []string{"text/", "application/json", "application/javascript", "application/xml", "image/svg+xml"} {
		if strings.HasPrefix(ct, p) {
			return true
		}
	}
	return false
}

// withGzip nén phản hồi văn bản khi client gửi Accept-Encoding: gzip. Bỏ qua request Range.
func withGzip(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Vary", "Accept-Encoding")
		if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") || r.Header.Get("Range") != "" {
			next.ServeHTTP(w, r)
			return
		}
		gw := &gzipWriter{ResponseWriter: w}
		defer gw.close()
		next.ServeHTTP(gw, r)
	})
}

// gzipWriter quyết định nén ở lần ghi đầu tiên, dựa trên header đã đặt.
type gzipWriter struct {
	http.ResponseWriter
	zw      *gzip.Writer
	decided bool
}

// decide chọn nén hay không rồi gửi header; gọi đúng một lần.
func (g *gzipWriter) decide(code int) {
	if g.decided {
		return
	}
	g.decided = true
	h := g.Header()
	ct := h.Get("Content-Type")
	skip := code < 200 || code == http.StatusNoContent || code == http.StatusNotModified ||
		h.Get("Content-Encoding") != "" || !compressible(ct)
	if cl, err := strconv.Atoi(h.Get("Content-Length")); err == nil && cl < minGzipBytes {
		skip = true
	}
	if !skip {
		h.Del("Content-Length")
		h.Set("Content-Encoding", "gzip")
		g.zw = gzipPool.Get().(*gzip.Writer)
		g.zw.Reset(g.ResponseWriter)
	}
	g.ResponseWriter.WriteHeader(code)
}

// WriteHeader gửi header sau khi quyết định nén.
func (g *gzipWriter) WriteHeader(code int) { g.decide(code) }

// Write ghi qua gzip nếu đã chọn nén.
func (g *gzipWriter) Write(b []byte) (int, error) {
	if !g.decided {
		if g.Header().Get("Content-Type") == "" {
			g.Header().Set("Content-Type", http.DetectContentType(b))
		}
		g.decide(http.StatusOK)
	}
	if g.zw != nil {
		return g.zw.Write(b)
	}
	return g.ResponseWriter.Write(b)
}

// close xả và trả gzip.Writer về pool.
func (g *gzipWriter) close() {
	if g.zw != nil {
		_ = g.zw.Close()
		gzipPool.Put(g.zw)
	}
}
