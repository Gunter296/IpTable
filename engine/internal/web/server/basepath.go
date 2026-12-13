package server

import (
	"fmt"
	"net/http"
	"strings"
)

// NormalizeBasePath chuẩn hoá đường dẫn gốc: "" hoặc "/" là gốc; còn lại bắt đầu bằng "/" và không kết thúc bằng "/".
// Từ chối đoạn rỗng, "..", ký tự lạ (khoảng trắng, ?, #, \) và dạng "//host" (tránh chuyển hướng mở).
func NormalizeBasePath(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "/" {
		return "", nil
	}
	if !strings.HasPrefix(s, "/") {
		s = "/" + s
	}
	s = strings.TrimRight(s, "/")
	for _, seg := range strings.Split(s[1:], "/") {
		if seg == "" || seg == ".." || seg == "." || strings.ContainsAny(seg, " ?#\\%\t\r\n") {
			return "", fmt.Errorf("ITABLE_WEB_BASE_PATH không hợp lệ: %q", s)
		}
	}
	return s, nil
}

// CookiePath trả Path của cookie phiên: base path nếu có, ngược lại "/".
func (c Config) CookiePath() string {
	if c.BasePath == "" {
		return "/"
	}
	return c.BasePath
}

// withBasePath bọc handler: bỏ tiền tố BasePath khỏi đường dẫn; "/prefix" chuyển sang "/prefix/"; ngoài prefix trả 404.
// "/healthz" luôn khả dụng ở gốc để healthcheck của container không phụ thuộc cấu hình prefix.
func (s *Server) withBasePath(next http.Handler) http.Handler {
	base := s.Cfg.BasePath
	if base == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case p == "/healthz":
			next.ServeHTTP(w, r)
		case p == base:
			http.Redirect(w, r, base+"/", http.StatusMovedPermanently)
		case strings.HasPrefix(p, base+"/"):
			r2 := r.Clone(r.Context())
			r2.URL.Path = strings.TrimPrefix(p, base)
			r2.URL.RawPath = ""
			next.ServeHTTP(w, r2)
		default:
			http.NotFound(w, r)
		}
	})
}
