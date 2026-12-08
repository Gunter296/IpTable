package graph

import (
	"net/http"
	"strconv"

	"itablev2/engine/internal/web/server"
	"itablev2/engine/internal/web/webcore"
)

// Handler là nhóm API graph.
type Handler struct {
	Core  *webcore.Store
	Store *Store
}

// Register đăng ký các endpoint graph.
func Register(s *server.Server, core *webcore.Store) {
	h := &Handler{Core: core, Store: &Store{Core: core}}
	s.Handle("GET /api/graph/neighborhood", server.Route{MinRole: server.RoleViewer}, h.neighborhood)
	s.Handle("GET /api/graph/overview", server.Route{MinRole: server.RoleViewer}, h.overview)
	s.Handle("POST /api/graph/overview/relayout", server.Route{MinRole: server.RoleOperator, Action: "graph_relayout"}, h.relayout)
}

// truthy đọc tham số bool dạng true/1.
func truthy(v string) bool { return v == "true" || v == "1" }

// neighborhood xử lý GET /api/graph/neighborhood?host&depth&batch&only_high&only_nat.
func (h *Handler) neighborhood(w http.ResponseWriter, r *http.Request) {
	b, ok := h.Core.BatchFromRequest(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	if q.Get("host") == "" {
		server.WriteError(w, 400, "validation_error", "Thiếu tham số host.", server.WithField("host"))
		return
	}
	ho, err := h.Core.GetHost(r.Context(), b, q.Get("host"))
	if err == webcore.ErrNotFound {
		server.WriteError(w, 404, "not_found", "Không tìm thấy host.")
		return
	}
	if err != nil {
		webcore.Internal(w, err)
		return
	}
	depth, _ := strconv.Atoi(q.Get("depth"))
	res, err := h.Store.Neighborhood(r.Context(), b, ho, max(depth, 1), truthy(q.Get("only_high")), truthy(q.Get("only_nat")))
	if err != nil {
		webcore.Internal(w, err)
		return
	}
	server.WriteJSON(w, 200, res)
}

// overview xử lý GET /api/graph/overview?batch.
func (h *Handler) overview(w http.ResponseWriter, r *http.Request) {
	b, ok := h.Core.BatchFromRequest(w, r)
	if !ok {
		return
	}
	ov, err := h.Store.Overview(r.Context(), b)
	if err != nil {
		webcore.Internal(w, err)
		return
	}
	server.WriteJSON(w, 200, ov)
}

// relayout xử lý POST /api/graph/overview/relayout?batch.
func (h *Handler) relayout(w http.ResponseWriter, r *http.Request) {
	b, ok := h.Core.BatchFromRequest(w, r)
	if !ok {
		return
	}
	server.AuditFrom(r.Context()).Object = "batch:" + b.ID
	ov, err := h.Store.Relayout(r.Context(), b)
	if err != nil {
		webcore.Internal(w, err)
		return
	}
	server.WriteJSON(w, 200, ov)
}
