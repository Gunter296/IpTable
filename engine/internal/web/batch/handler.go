// Package batch phục vụ danh sách đợt và Tổng quan (Task 4).
package batch

import (
	"net/http"

	"itablev2/engine/internal/web/server"
	"itablev2/engine/internal/web/webcore"
)

// Handler là nhóm API đợt.
type Handler struct {
	Core *webcore.Store
}

// Register đăng ký GET /api/batches và /api/batches/{id}/summary.
func Register(s *server.Server, core *webcore.Store) {
	h := &Handler{Core: core}
	s.Handle("GET /api/batches", server.Route{MinRole: server.RoleViewer}, h.list)
	s.Handle("GET /api/batches/{id}/summary", server.Route{MinRole: server.RoleViewer}, h.summary)
}

// list trả mảng đợt completed.
func (h *Handler) list(w http.ResponseWriter, r *http.Request) {
	bs, err := h.Core.ListBatches(r.Context())
	if err != nil {
		webcore.Internal(w, err)
		return
	}
	server.WriteJSON(w, 200, bs)
}

// summary trả Tổng quan của một đợt.
func (h *Handler) summary(w http.ResponseWriter, r *http.Request) {
	b, err := h.Core.Resolve(r.Context(), r.PathValue("id"))
	if err != nil {
		if err == webcore.ErrNotFound {
			server.WriteError(w, 404, "not_found", "Không tìm thấy đợt.")
			return
		}
		webcore.Internal(w, err)
		return
	}
	out, err := h.build(r, b)
	if err != nil {
		webcore.Internal(w, err)
		return
	}
	server.WriteJSON(w, 200, out)
}
