// Package finding phục vụ Findings, Anomaly theo rule che và Ngoại lệ (Task 7).
package finding

import (
	"net/http"
	"strings"
	"time"

	"itablev2/engine/internal/web/server"
	"itablev2/engine/internal/web/webcore"
)

// Handler là nhóm API finding.
type Handler struct {
	Core  *webcore.Store
	Clock func() time.Time
}

// Register đăng ký các endpoint finding và ngoại lệ.
func Register(s *server.Server, core *webcore.Store) {
	h := &Handler{Core: core, Clock: s.Deps.Now}
	v := server.Route{MinRole: server.RoleViewer}
	s.Handle("GET /api/findings", v, h.list)
	s.Handle("GET /api/anomalies/by-shadower", v, h.byShadower)
	s.Handle("GET /api/exceptions", v, h.listExceptions)
	s.Handle("POST /api/exceptions", server.Route{MinRole: server.RoleAdmin, Action: "create_exception"}, h.createException)
	s.Handle("POST /api/exceptions/{id}/revoke", server.Route{MinRole: server.RoleAdmin, Action: "revoke_exception",
		Object: func(r *http.Request) string { return r.PathValue("id") }}, h.revokeException)
}

// list xử lý GET /api/findings.
func (h *Handler) list(w http.ResponseWriter, r *http.Request) {
	b, ok := h.Core.BatchFromRequest(w, r)
	if !ok {
		return
	}
	q := r.URL.Query()
	pg := server.ParsePage(r, 50)
	f := webcore.FindingFilter{Severity: q.Get("severity"), Policy: q.Get("policy"), Group: q.Get("group"),
		Lifecycle: q.Get("lifecycle"), Host: strings.TrimSpace(q.Get("host")),
		ShowWhitelisted: q.Get("show_whitelisted") == "1" || q.Get("show_whitelisted") == "true", Limit: pg.Size, Offset: pg.Offset()}
	items, total, err := h.Core.ListFindings(r.Context(), b, f)
	if err != nil {
		webcore.Internal(w, err)
		return
	}
	server.WriteJSON(w, 200, server.NewPaged(items, total, pg))
}
