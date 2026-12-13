package riskcfg

import (
	"errors"
	"net/http"
	"strconv"

	"itablev2/engine/internal/web/server"
	"itablev2/engine/internal/web/webcore"
)

// Handler là nhóm API cấu hình rủi ro.
type Handler struct {
	Store *Store
}

// Register đăng ký GET (mọi vai trò; bản nháp chỉ admin thấy), PUT draft và POST apply (admin).
func Register(s *server.Server) {
	h := &Handler{Store: &Store{Pool: s.Deps.Pool, SchemaPath: s.Cfg.SchemasDir, PolicyYAML: s.Cfg.PolicyYAML}}
	s.Handle("GET /api/risk-config", server.Route{MinRole: server.RoleViewer}, h.get)
	s.Handle("PUT /api/risk-config/draft", server.Route{MinRole: server.RoleAdmin, Action: "save_risk_draft"}, h.putDraft)
	s.Handle("POST /api/risk-config/apply", server.Route{MinRole: server.RoleAdmin, Action: "apply_risk_config"}, h.apply)
}

// get xử lý GET /api/risk-config.
func (h *Handler) get(w http.ResponseWriter, r *http.Request) {
	p := server.CurrentUser(r.Context())
	st, err := h.Store.Get(r.Context(), p != nil && p.Role >= server.RoleAdmin)
	if err != nil {
		webcore.Internal(w, err)
		return
	}
	server.WriteJSON(w, 200, st)
}

// putDraft xử lý PUT /api/risk-config/draft {content}.
func (h *Handler) putDraft(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Content *Content `json:"content"`
	}
	if !server.DecodeJSON(w, r, &b) {
		return
	}
	if b.Content == nil {
		server.WriteError(w, 400, "validation_error", "Thiếu nội dung cấu hình.", server.WithField("content"))
		return
	}
	st, err := h.Store.SaveDraft(r.Context(), *b.Content, p(r))
	var fe *FieldError
	switch {
	case errors.As(err, &fe):
		server.WriteError(w, 400, "validation_error", fe.Msg, server.WithField(fe.Field))
	case err != nil:
		webcore.Internal(w, err)
	default:
		server.AuditFrom(r.Context()).Object = "draft"
		server.WriteJSON(w, 200, st)
	}
}

// apply xử lý POST /api/risk-config/apply.
func (h *Handler) apply(w http.ResponseWriter, r *http.Request) {
	st, err := h.Store.Apply(r.Context(), p(r))
	switch {
	case errors.Is(err, ErrNoDraft):
		server.WriteError(w, 409, "no_draft", "Chưa có bản nháp để áp dụng.")
	case err != nil:
		webcore.Internal(w, err)
	default:
		server.AuditFrom(r.Context()).Object = "v" + strconv.Itoa(st.Active.Version)
		server.WriteJSON(w, 200, st)
	}
}

// p trả tên người thao tác.
func p(r *http.Request) string {
	if u := server.CurrentUser(r.Context()); u != nil {
		return u.Username
	}
	return ""
}
