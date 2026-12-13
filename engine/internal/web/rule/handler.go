// Package rule phục vụ Tìm rule và chi tiết rule (Task 6).
package rule

import (
	"errors"
	"net/http"
	"strings"

	"itablev2/engine/internal/web/host"
	"itablev2/engine/internal/web/query"
	"itablev2/engine/internal/web/server"
	"itablev2/engine/internal/web/webcore"
)

// Handler là nhóm API rule.
type Handler struct {
	Core *webcore.Store
}

// Register đăng ký GET /api/rules/search và GET /api/hosts/{h}/rules/{fp}.
func Register(s *server.Server, core *webcore.Store) {
	h := &Handler{Core: core}
	v := server.Route{MinRole: server.RoleViewer}
	s.Handle("GET /api/rules/search", v, h.search)
	s.Handle("GET /api/hosts/{h}/rules/{fp}", v, h.detail)
}

// syntaxError ghi 400 query_syntax với field q và pos.
func syntaxError(w http.ResponseWriter, err error) bool {
	var se *query.SyntaxError
	if errors.As(err, &se) {
		server.WriteError(w, 400, "query_syntax", se.Msg, server.WithField("q"), server.WithPos(se.Pos))
		return true
	}
	return false
}

// search xử lý GET /api/rules/search?q&batch&page.
func (h *Handler) search(w http.ResponseWriter, r *http.Request) {
	b, ok := h.Core.BatchFromRequest(w, r)
	if !ok {
		return
	}
	src := strings.TrimSpace(r.URL.Query().Get("q"))
	expr, err := query.Parse(src, query.ModeRule)
	if err != nil {
		if !syntaxError(w, err) {
			webcore.Internal(w, err)
		}
		return
	}
	pg := server.ParsePage(r, 15)
	pg.Size = 15 // cố định 15 dòng/trang (đổi từ 10 của D-209 theo yêu cầu phân trang 15 dòng)
	res, err := searchRules(r.Context(), h.Core, b, expr, pg)
	if err != nil {
		webcore.Internal(w, err)
		return
	}
	server.WriteJSON(w, 200, res)
}

// detail xử lý chi tiết một rule theo fingerprint.
func (h *Handler) detail(w http.ResponseWriter, r *http.Request) {
	b, ok := h.Core.BatchFromRequest(w, r)
	if !ok {
		return
	}
	ho, err := h.Core.GetHost(r.Context(), b, r.PathValue("h"))
	if errors.Is(err, webcore.ErrNotFound) {
		server.WriteError(w, 404, "not_found", "Không tìm thấy host.")
		return
	}
	if err != nil {
		webcore.Internal(w, err)
		return
	}
	out, err := buildDetail(r, h.Core, b, ho, r.PathValue("fp"))
	if errors.Is(err, webcore.ErrNotFound) {
		server.WriteError(w, 404, "not_found", "Không tìm thấy rule.")
		return
	}
	if err != nil {
		webcore.Internal(w, err)
		return
	}
	server.WriteJSON(w, 200, out)
}

var _ = host.Mask
