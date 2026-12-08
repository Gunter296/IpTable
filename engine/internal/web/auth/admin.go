package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"itablev2/engine/internal/web/audit"
	"itablev2/engine/internal/web/server"
)

// adminLock là khoá advisory tuần tự hoá mọi thay đổi vai trò/khoá tài khoản (bảo vệ admin cuối cùng).
const adminLock = 7403

// maxExportRows là số dòng tối đa của một file CSV audit (D-194).
const maxExportRows = 100000

// usernameRe là dạng tên đăng nhập hợp lệ (chỉ ASCII an toàn, tối đa 64).
var usernameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$`)

// validRole kiểm tra vai trò hợp lệ.
func validRole(r string) bool { return r == "viewer" || r == "operator" || r == "admin" }

// adminH là nhóm API quản trị tài khoản và audit (admin).
type adminH struct {
	Svc *Service
	Srv *server.Server
}

// registerAdmin đăng ký API quản trị tài khoản và audit (Task 12).
func registerAdmin(s *server.Server, svc *Service) {
	h := &adminH{Svc: svc, Srv: s}
	ad := func(action string) server.Route { return server.Route{MinRole: server.RoleAdmin, Action: action} }
	s.Handle("GET /api/users", ad(""), h.list)
	s.Handle("POST /api/users", ad("create_user"), h.create)
	s.Handle("PATCH /api/users/{id}", ad("update_user"), h.patch)
	s.Handle("POST /api/users/{id}/reset-password", ad("reset_password"), h.reset)
	s.Handle("POST /api/users/{id}/unlock", ad("unlock_user"), h.unlock)
	s.Handle("GET /api/audit", ad(""), h.auditList)
	s.Handle("POST /api/audit/export", ad("export_audit_csv"), h.auditExport)
}

// list xử lý GET /api/users (mảng, không phân trang).
func (h *adminH) list(w http.ResponseWriter, r *http.Request) {
	us, err := h.Svc.Store.List(r.Context())
	if err != nil {
		server.WriteError(w, 500, "internal", "Lỗi hệ thống.")
		return
	}
	now := h.Svc.Now()
	out := make([]UserDTO, 0, len(us))
	for _, u := range us {
		out = append(out, ToDTO(u, now))
	}
	server.WriteJSON(w, 200, out)
}

// tempPassword sinh mật khẩu tạm, hash và hạn dùng.
func (h *adminH) tempPassword() (plain, hash string, exp time.Time, err error) {
	if plain, err = GenerateTempPassword(16); err != nil {
		return
	}
	if hash, err = HashPassword(plain); err != nil {
		return
	}
	return plain, hash, h.Svc.Now().Add(time.Duration(h.Svc.Cfg.TempPwHours) * time.Hour), nil
}

// create xử lý POST /api/users {username, full_name?, role}: trả user và mật khẩu tạm (chỉ một lần).
func (h *adminH) create(w http.ResponseWriter, r *http.Request) {
	var b struct{ Username, FullName, Role string }
	b2 := struct {
		Username string `json:"username"`
		FullName string `json:"full_name"`
		Role     string `json:"role"`
	}{}
	if !server.DecodeJSON(w, r, &b2) {
		return
	}
	b.Username, b.FullName, b.Role = strings.TrimSpace(b2.Username), strings.TrimSpace(b2.FullName), b2.Role
	server.AuditFrom(r.Context()).Object = "user:" + clip(b.Username, 64)
	if !usernameRe.MatchString(b.Username) {
		server.WriteError(w, 400, "invalid_user", "Tên đăng nhập không hợp lệ (1–64 ký tự: chữ, số, . _ @ -).", server.WithField("username"))
		return
	}
	if !validRole(b.Role) || len([]rune(b.FullName)) > 200 {
		server.WriteError(w, 400, "validation_error", "Vai trò hoặc họ tên không hợp lệ.", server.WithField("role"))
		return
	}
	plain, hash, exp, err := h.tempPassword()
	if err == nil {
		var id int64
		id, err = h.Svc.Store.Insert(r.Context(), UserRow{Username: b.Username, FullName: b.FullName, Role: b.Role,
			PasswordHash: hash, MustChange: true, TempExpires: &exp}, actorName(r))
		if err == nil {
			h.writeUser(w, r, id, map[string]any{"temp_password": plain})
			return
		}
	}
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23505" {
		server.WriteError(w, 409, "username_taken", "Tên đăng nhập đã tồn tại.", server.WithField("username"))
		return
	}
	server.WriteError(w, 500, "internal", "Lỗi hệ thống.")
}

// actorName trả tên người thao tác.
func actorName(r *http.Request) string {
	if p := server.CurrentUser(r.Context()); p != nil {
		return p.Username
	}
	return ""
}

// writeUser đọc lại user và ghi {user, ...extra}.
func (h *adminH) writeUser(w http.ResponseWriter, r *http.Request, id int64, extra map[string]any) {
	u, err := h.Svc.Store.ByID(r.Context(), id)
	if err != nil {
		server.WriteError(w, 500, "internal", "Lỗi hệ thống.")
		return
	}
	out := map[string]any{"user": ToDTO(u, h.Svc.Now())}
	for k, v := range extra {
		out[k] = v
	}
	server.WriteJSON(w, 200, out)
}

// target đọc {id} và tìm user; ghi 404 nếu không có.
func (h *adminH) target(w http.ResponseWriter, r *http.Request) (*UserRow, bool) {
	id, ok := ParseUserID(r.PathValue("id"))
	if ok {
		u, err := h.Svc.Store.ByID(r.Context(), id)
		if err == nil {
			server.AuditFrom(r.Context()).Object = "user:" + u.Username
			return u, true
		}
		if !errors.Is(err, ErrNotFound) {
			server.WriteError(w, 500, "internal", "Lỗi hệ thống.")
			return nil, false
		}
	}
	server.WriteError(w, 404, "not_found", "Không tìm thấy tài khoản.")
	return nil, false
}

// patch xử lý PATCH /api/users/{id} {role?, disabled?}; admin hoạt động cuối không bị hạ/khoá (D-192).
func (h *adminH) patch(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Role     *string `json:"role"`
		Disabled *bool   `json:"disabled"`
	}
	u, ok := h.target(w, r)
	if !ok || !server.DecodeJSON(w, r, &b) {
		return
	}
	if b.Role != nil && !validRole(*b.Role) {
		server.WriteError(w, 400, "validation_error", "Vai trò không hợp lệ.", server.WithField("role"))
		return
	}
	switch err := h.applyPatch(r.Context(), u, b.Role, b.Disabled); {
	case errors.Is(err, errLastAdmin):
		server.AuditFrom(r.Context()).Object = "user:" + u.Username + " (last_admin_guard)"
		server.WriteError(w, 409, "last_admin", "Không thể hạ vai trò hoặc khoá admin hoạt động cuối cùng.")
	case err != nil:
		server.WriteError(w, 500, "internal", "Lỗi hệ thống.")
	default:
		h.writeUser(w, r, u.ID, nil)
	}
}

// errLastAdmin báo thao tác sẽ làm hệ thống không còn admin hoạt động.
var errLastAdmin = errors.New("admin cuối cùng")

// applyPatch cập nhật vai trò/khoá trong một giao dịch có khoá advisory; khoá tài khoản thì thu hồi phiên.
func (h *adminH) applyPatch(ctx context.Context, u *UserRow, role *string, disabled *bool) error {
	tx, err := h.Svc.Store.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, adminLock); err != nil {
		return err
	}
	cur, err := scanUser(tx.QueryRow(ctx, `SELECT `+userCols+` FROM web_user WHERE user_id=$1 FOR UPDATE`, u.ID))
	if err != nil {
		return err
	}
	newRole, newDis := cur.Role, cur.Disabled
	if role != nil {
		newRole = *role
	}
	if disabled != nil {
		newDis = *disabled
	}
	if err := guardLastAdmin(ctx, tx, cur, newRole, newDis); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE web_user SET role=$2, disabled=$3 WHERE user_id=$1`, cur.ID, newRole, newDis); err != nil {
		return err
	}
	if newDis && !cur.Disabled {
		if _, err := tx.Exec(ctx, `DELETE FROM web_session WHERE user_id=$1`, cur.ID); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// guardLastAdmin trả errLastAdmin nếu thay đổi làm mất admin hoạt động cuối cùng.
func guardLastAdmin(ctx context.Context, tx pgx.Tx, cur *UserRow, newRole string, newDis bool) error {
	wasAdmin := cur.Role == "admin" && !cur.Disabled
	stays := newRole == "admin" && !newDis
	if !wasAdmin || stays {
		return nil
	}
	n, err := ActiveAdminsExcept(ctx, tx, cur.ID)
	if err != nil {
		return err
	}
	if n == 0 {
		return errLastAdmin
	}
	return nil
}

// reset xử lý POST /api/users/{id}/reset-password: mật khẩu tạm mới, thu hồi phiên, bắt đổi khi đăng nhập.
func (h *adminH) reset(w http.ResponseWriter, r *http.Request) {
	u, ok := h.target(w, r)
	if !ok {
		return
	}
	plain, hash, exp, err := h.tempPassword()
	if err == nil {
		if err = h.Svc.Store.SetPassword(r.Context(), u.ID, hash, true, &exp); err == nil {
			err = h.Svc.Store.DeleteUserSessions(r.Context(), u.ID, "")
		}
	}
	if err != nil {
		server.WriteError(w, 500, "internal", "Lỗi hệ thống.")
		return
	}
	server.WriteJSON(w, 200, map[string]string{"temp_password": plain})
}

// unlock xử lý POST /api/users/{id}/unlock.
func (h *adminH) unlock(w http.ResponseWriter, r *http.Request) {
	u, ok := h.target(w, r)
	if !ok {
		return
	}
	if err := h.Svc.Store.UnlockUser(r.Context(), u.ID); err != nil {
		server.WriteError(w, 500, "internal", "Lỗi hệ thống.")
		return
	}
	h.writeUser(w, r, u.ID, nil)
}

// filterFrom đọc bộ lọc audit từ map chuỗi (query hoặc thân JSON); lỗi → ghi 400 và trả ok=false.
func filterFrom(w http.ResponseWriter, get func(string) string) (audit.Filter, bool) {
	f := audit.Filter{Actor: strings.TrimSpace(get("actor")), Action: strings.TrimSpace(get("action")),
		Result: strings.TrimSpace(get("result")), Object: strings.TrimSpace(get("object"))}
	if !audit.ValidResult(f.Result) {
		server.WriteError(w, 400, "validation_error", "Kết quả phải là ok, denied hoặc error.", server.WithField("result"))
		return f, false
	}
	var err error
	if f.From, err = parseDay(get("from"), false); err == nil {
		f.To, err = parseDay(get("to"), true)
	}
	if err != nil {
		server.WriteError(w, 400, "validation_error", "Ngày phải có dạng YYYY-MM-DD.", server.WithField("from"))
		return f, false
	}
	return f, true
}

// parseDay đọc ngày YYYY-MM-DD theo giờ Sài Gòn; endOfDay=true trả đầu ngày kế tiếp (khoảng nửa mở).
func parseDay(s string, endOfDay bool) (*time.Time, error) {
	if s == "" {
		return nil, nil
	}
	t, err := time.ParseInLocation("2006-01-02", s, server.Saigon())
	if err != nil {
		return nil, err
	}
	if endOfDay {
		t = t.AddDate(0, 0, 1)
	}
	return &t, nil
}

// auditList xử lý GET /api/audit.
func (h *adminH) auditList(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f, ok := filterFrom(w, q.Get)
	if !ok {
		return
	}
	pg := server.ParsePage(r, 15)
	total, err := audit.Count(r.Context(), h.Svc.Store.Pool, f)
	var rows []audit.Row
	if err == nil {
		rows, err = audit.Query(r.Context(), h.Svc.Store.Pool, f, pg.Size, pg.Offset())
	}
	if err != nil {
		server.WriteError(w, 500, "internal", "Lỗi hệ thống.")
		return
	}
	items := make([]map[string]any, 0, len(rows))
	for _, x := range rows {
		items = append(items, map[string]any{"id": fmt.Sprintf("AU-%d", x.ID), "at": server.DisplayTime(x.At), "actor": x.Actor,
			"role": x.Role, "action": x.Action, "object": x.Object, "result": x.Result, "ip": x.IP})
	}
	server.WriteJSON(w, 200, server.NewPaged(items, total, pg))
}

// auditExport xử lý POST /api/audit/export: trả CSV theo bộ lọc, tối đa 100.000 dòng.
func (h *adminH) auditExport(w http.ResponseWriter, r *http.Request) {
	var b map[string]string
	if !server.DecodeJSON(w, r, &b) {
		return
	}
	f, ok := filterFrom(w, func(k string) string { return b[k] })
	if !ok {
		return
	}
	n, err := audit.Count(r.Context(), h.Svc.Store.Pool, f)
	ai := server.AuditFrom(r.Context())
	ai.Detail = map[string]any{"filter": b, "rows": n}
	switch {
	case err != nil:
		server.WriteError(w, 500, "internal", "Lỗi hệ thống.")
	case n > maxExportRows:
		server.WriteError(w, 400, "too_many_rows", fmt.Sprintf("Kết quả có %d dòng, vượt giới hạn %d; hãy thu hẹp bộ lọc.", n, maxExportRows))
	default:
		h.streamCSV(w, r, f)
	}
}

// streamCSV ghi file CSV theo con trỏ (không giữ cả tập trong bộ nhớ).
func (h *adminH) streamCSV(w http.ResponseWriter, r *http.Request, f audit.Filter) {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="audit.csv"`)
	w.Header().Set("Cache-Control", "no-store")
	cw, err := audit.NewCSVWriter(w, server.Saigon())
	if err == nil {
		err = audit.Each(r.Context(), h.Svc.Store.Pool, f, cw.Write)
	}
	if err == nil {
		err = cw.Flush()
	}
	if err != nil {
		fmt.Println("lỗi xuất CSV:", err)
	}
}
