package server

import (
	"net/http"
	"strings"
)

// Các phiên bản giao diện được phục vụ cạnh nhau (D-261). Mỗi phiên bản có URL API riêng cùng tiền tố với UI của nó.
const (
	versionV1    = "/v1"    // giao diện v1: UI ở /v1/ (cũng là gốc "/"), API ở /v1/api/
	versionProto = "/proto" // giao diện prototype đã nối API: UI ở /proto/, API ở /proto/api/
)

// withVersion bọc handler: /v1/api/… và /proto/api/… dùng chung router với /api/… (không đổi nghiệp vụ);
// /v1/… là bí danh của gốc tĩnh. /proto/… (UI) là thư mục con của StaticFS nên giữ nguyên đường dẫn.
func (s *Server) withVersion(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case p == versionV1 || p == versionProto:
			http.Redirect(w, r, p+"/", http.StatusMovedPermanently)
			return
		case strings.HasPrefix(p, versionV1+"/api/"), strings.HasPrefix(p, versionProto+"/api/"):
			p = p[strings.Index(p, "/api/"):]
		case strings.HasPrefix(p, versionV1+"/"):
			p = strings.TrimPrefix(p, versionV1)
		default:
			next.ServeHTTP(w, r)
			return
		}
		r2 := r.Clone(r.Context())
		r2.URL.Path, r2.URL.RawPath = p, ""
		next.ServeHTTP(w, r2)
	})
}
