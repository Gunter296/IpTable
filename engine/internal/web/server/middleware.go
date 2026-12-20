package server

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net"
	"net/http"
	"strings"
)

// SessionCookie là tên cookie phiên.
const SessionCookie = "itable_session"

// DefaultMaxBody là giới hạn thân request JSON (1 MiB).
const DefaultMaxBody = 1 << 20

// Route mô tả chính sách của một endpoint.
type Route struct {
	Public          bool                       // không cần phiên (login)
	NoCSRF          bool                       // bỏ kiểm CSRF (login)
	AllowMustChange bool                       // cho phép khi must_change
	MinRole         Role                       // vai trò tối thiểu
	Action          string                     // tên action audit (rỗng = không audit)
	Object          func(*http.Request) string // đối tượng audit tính từ path
	MaxBody         int64                      // giới hạn thân (0 = DefaultMaxBody)
}

// Handle đăng ký handler với chuỗi middleware: phiên → must_change → vai trò → CSRF → audit.
func (s *Server) Handle(pattern string, rt Route, h http.HandlerFunc) {
	s.mux.Handle(pattern, s.wrap(rt, h))
}

// wrap dựng chuỗi middleware quanh handler.
func (s *Server) wrap(rt Route, h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ai := &AuditInfo{}
		ctx := context.WithValue(r.Context(), keyAudit, ai)
		if !rt.Public {
			p := s.authenticate(w, r)
			if p == nil {
				return
			}
			ctx = context.WithValue(ctx, keyPrincipal, p)
			if ri := reqInfoFrom(ctx); ri != nil {
				ri.User = p.Username
			}
			r = r.WithContext(ctx)
			if !s.authorize(w, r, rt, p, ai) {
				return
			}
		}
		r = r.WithContext(ctx)
		if !s.checkCSRF(w, r, rt) {
			return
		}
		limit := rt.MaxBody
		if limit == 0 {
			limit = DefaultMaxBody
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		h(sw, r)
		s.finishAudit(r, rt, ai, sw.status)
	})
}

// authenticate tra phiên từ cookie; ghi 401 và trả nil nếu không hợp lệ.
func (s *Server) authenticate(w http.ResponseWriter, r *http.Request) *Principal {
	c, err := r.Cookie(SessionCookie)
	if err != nil || c.Value == "" || s.Deps.Sessions == nil {
		WriteError(w, http.StatusUnauthorized, "unauthorized", "Chưa đăng nhập hoặc phiên đã hết hạn.")
		return nil
	}
	p, err := s.Deps.Sessions.Resolve(r.Context(), c.Value, s.clientIP(r))
	if err != nil || p == nil {
		WriteError(w, http.StatusUnauthorized, "unauthorized", "Chưa đăng nhập hoặc phiên đã hết hạn.")
		return nil
	}
	p.CSRF = CSRFToken(c.Value)
	return p
}

// authorize kiểm must_change và vai trò; từ chối vì quyền thì ghi audit denied.
func (s *Server) authorize(w http.ResponseWriter, r *http.Request, rt Route, p *Principal, ai *AuditInfo) bool {
	if p.MustChange && !rt.AllowMustChange {
		WriteError(w, http.StatusForbidden, "must_change_password", "Bạn phải đổi mật khẩu trước khi tiếp tục.")
		return false
	}
	if p.Role < rt.MinRole {
		if rt.Action != "" {
			ai.Result = "denied"
			s.writeAudit(r, rt, ai, p, "denied")
		}
		WriteError(w, http.StatusForbidden, "forbidden", "Thao tác yêu cầu quyền tối thiểu '"+rt.MinRole.String()+"'.")
		return false
	}
	return true
}

// checkCSRF yêu cầu X-CSRF-Token khớp phiên với mọi method ghi (trừ route NoCSRF).
func (s *Server) checkCSRF(w http.ResponseWriter, r *http.Request, rt Route) bool {
	if rt.NoCSRF || r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions {
		return true
	}
	p := CurrentUser(r.Context())
	got := r.Header.Get("X-CSRF-Token")
	if p == nil || got == "" || subtle.ConstantTimeCompare([]byte(got), []byte(p.CSRF)) != 1 {
		WriteError(w, http.StatusForbidden, "csrf_invalid", "Mã CSRF không hợp lệ.")
		return false
	}
	return true
}

// CSRFToken suy token CSRF từ token phiên (gắn chặt với phiên, không lưu thêm).
func CSRFToken(sessionToken string) string {
	sum := sha256.Sum256([]byte("itable-csrf:" + sessionToken))
	return hex.EncodeToString(sum[:])
}

// finishAudit ghi đúng một dòng audit cho lệnh có Action, trừ khi handler đã Skip.
func (s *Server) finishAudit(r *http.Request, rt Route, ai *AuditInfo, status int) {
	if rt.Action == "" || ai.Skip || ai.Result == "denied" {
		return
	}
	res := ai.Result
	if res == "" {
		res = "ok"
		if status >= 400 {
			res = "error"
		}
	}
	s.writeAudit(r, rt, ai, CurrentUser(r.Context()), res)
}

// writeAudit dựng Entry từ route, principal và AuditInfo rồi ghi.
func (s *Server) writeAudit(r *http.Request, rt Route, ai *AuditInfo, p *Principal, result string) {
	if s.Deps.Audit == nil {
		return
	}
	obj := ai.Object
	if obj == "" && rt.Object != nil {
		obj = rt.Object(r)
	}
	e := auditEntry(rt.Action, obj, result, s.clientIP(r), ai, p)
	_ = s.Deps.Audit.Write(context.WithoutCancel(r.Context()), e)
}

// clientIP lấy IP client; chỉ tin X-Forwarded-For khi TrustProxy bật.
func (s *Server) clientIP(r *http.Request) string {
	if s.Cfg.TrustProxy {
		if xf := r.Header.Get("X-Forwarded-For"); xf != "" {
			return strings.TrimSpace(strings.Split(xf, ",")[0])
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// ClientIP là phiên bản xuất cho handler (đăng nhập).
func (s *Server) ClientIP(r *http.Request) string { return s.clientIP(r) }

// statusWriter ghi nhớ mã trạng thái để audit.
type statusWriter struct {
	http.ResponseWriter
	status int
}

// WriteHeader ghi nhớ mã rồi chuyển tiếp.
func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

// Unwrap trả writer bên dưới (cho RecordError và http.ResponseController).
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
