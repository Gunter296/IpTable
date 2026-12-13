package auth

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"itablev2/engine/internal/web/server"
)

// Handler là nhóm API phiên và tài khoản cá nhân.
type Handler struct {
	Svc *Service
	Srv *server.Server
}

// Register đăng ký login, logout, me, đổi mật khẩu và API quản trị tài khoản.
func Register(s *server.Server, svc *Service) {
	h := &Handler{Svc: svc, Srv: s}
	s.Handle("POST /api/login", server.Route{Public: true, NoCSRF: true, Action: "login"}, h.login)
	s.Handle("POST /api/logout", server.Route{MinRole: server.RoleViewer, AllowMustChange: true, Action: "logout"}, h.logout)
	s.Handle("GET /api/me", server.Route{MinRole: server.RoleViewer, AllowMustChange: true}, h.me)
	s.Handle("POST /api/me/password", server.Route{MinRole: server.RoleViewer, AllowMustChange: true, Action: "change_password"}, h.changePassword)
	registerAdmin(s, svc)
}

// loginBody là thân yêu cầu đăng nhập.
type loginBody struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// login xử lý POST /api/login.
func (h *Handler) login(w http.ResponseWriter, r *http.Request) {
	var b loginBody
	ai := server.AuditFrom(r.Context())
	if !server.DecodeJSON(w, r, &b) {
		return
	}
	b.Username = strings.TrimSpace(b.Username)
	if len(b.Username) > 64 {
		b.Username = b.Username[:64]
	}
	ai.Actor, ai.Detail = b.Username, map[string]any{"ua": clip(r.UserAgent(), 200)}
	tok, u, err := h.Svc.Login(r.Context(), b.Username, b.Password, h.Srv.ClientIP(r))
	if u != nil {
		ai.Role = u.Role
	}
	if err != nil {
		ai.Result = "error"
		h.loginError(w, err)
		return
	}
	h.setCookie(w, tok, int(time.Duration(h.Svc.Cfg.SessionHours)*time.Hour/time.Second))
	server.WriteJSON(w, 200, map[string]any{"user": ToDTO(u, h.Svc.Now()), "csrf": server.CSRFToken(tok)})
}

// clip cắt chuỗi tối đa n byte.
func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// loginError ánh xạ lỗi đăng nhập sang mã HTTP và message tiếng Việt.
func (h *Handler) loginError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrLocked):
		server.WriteError(w, 423, "account_locked", "Tài khoản tạm khoá. Thử lại sau 15 phút hoặc liên hệ admin.")
	case errors.Is(err, ErrTempExpired):
		server.WriteError(w, 401, "temp_expired", "Mật khẩu tạm đã hết hạn. Liên hệ admin để cấp lại.")
	case errors.Is(err, ErrBadCredentials):
		server.WriteError(w, 401, "bad_credentials", "Sai tên đăng nhập hoặc mật khẩu")
	default:
		server.WriteError(w, 500, "internal", "Lỗi hệ thống.")
	}
}

// setCookie đặt cookie phiên (HttpOnly, SameSite=Strict, Secure khi TLS).
func (h *Handler) setCookie(w http.ResponseWriter, tok string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: server.SessionCookie, Value: tok, Path: h.Svc.Cfg.CookiePath(), MaxAge: maxAge,
		HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: h.Svc.Cfg.TLS})
}

// logout xoá phiên hiện tại và cookie.
func (h *Handler) logout(w http.ResponseWriter, r *http.Request) {
	p := server.CurrentUser(r.Context())
	_ = h.Svc.Store.DeleteSession(r.Context(), p.SessionID)
	h.setCookie(w, "", -1)
	server.WriteJSON(w, 200, map[string]bool{"ok": true})
}

// me trả user, csrf và 10 lần đăng nhập gần nhất.
func (h *Handler) me(w http.ResponseWriter, r *http.Request) {
	p := server.CurrentUser(r.Context())
	u, err := h.Svc.Store.ByID(r.Context(), p.ID)
	if err != nil {
		server.WriteError(w, 500, "internal", "Lỗi hệ thống.")
		return
	}
	recs, _ := h.Svc.Store.RecentLogins(r.Context(), p.Username, 10)
	out := make([]map[string]string, 0, len(recs))
	for _, x := range recs {
		out = append(out, map[string]string{"at": server.DisplayTime(x.At), "ip": x.IP, "ua": x.UA, "result": x.Result})
	}
	server.WriteJSON(w, 200, map[string]any{"user": ToDTO(u, h.Svc.Now()), "csrf": p.CSRF, "recent_logins": out})
}

// changePassword xử lý POST /api/me/password.
func (h *Handler) changePassword(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Old string `json:"old_password"`
		New string `json:"new_password"`
	}
	if !server.DecodeJSON(w, r, &b) {
		return
	}
	p := server.CurrentUser(r.Context())
	server.AuditFrom(r.Context()).Object = "user:" + p.Username
	switch err := h.Svc.ChangePassword(r.Context(), p, b.Old, b.New); {
	case err == nil:
		server.WriteJSON(w, 200, map[string]bool{"ok": true})
	case errors.Is(err, ErrWeakPassword):
		server.WriteError(w, 400, "weak_password", "Mật khẩu mới phải có ít nhất 12 ký tự và khác mật khẩu cũ.", server.WithField("new_password"))
	case errors.Is(err, ErrBadCredentials):
		server.WriteError(w, 400, "bad_credentials", "Mật khẩu hiện tại không đúng.", server.WithField("old_password"))
	default:
		server.WriteError(w, 500, "internal", "Lỗi hệ thống.")
	}
}
