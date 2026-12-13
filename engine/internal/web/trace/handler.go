package trace

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"itablev2/engine/internal/adapter"
	"itablev2/engine/internal/configrepo"
	"itablev2/engine/internal/model"
	"itablev2/engine/internal/policyconfig"
	engtrace "itablev2/engine/internal/trace"
	"itablev2/engine/internal/web/query"
	"itablev2/engine/internal/web/server"
	"itablev2/engine/internal/web/webcore"
)

// maxHosts là số host tối đa một truy vấn multi.
const maxHosts = 200

// Tracer là hàm trace một gói (engine/internal/trace.Trace).
type Tracer func(ctx context.Context, in model.EngineInput, p engtrace.Packet) (engtrace.Result, error)

// Loader dựng EngineInput của một snapshot.
type Loader interface {
	Load(ctx context.Context, snapshotID int64, cfg configrepo.ConfigRef) (model.EngineInput, error)
}

// Handler là nhóm API Forensic.
type Handler struct {
	Core   *webcore.Store
	Tracer Tracer
	Loader Loader
	Now    func() time.Time
}

// Register đăng ký POST /api/trace (mọi vai trò đã đăng nhập; ghi audit forensic_trace).
func Register(s *server.Server, core *webcore.Store, now func() time.Time) {
	h := &Handler{Core: core, Tracer: engtrace.Trace, Loader: adapter.DbInputAdapter{Pool: core.Pool}, Now: now}
	s.Handle("POST /api/trace", server.Route{MinRole: server.RoleViewer, Action: "forensic_trace"}, h.trace)
}

// target là một server cần trace.
type target struct {
	ServerID int64
	Name, IP string
}

// trace xử lý POST /api/trace {q}.
func (h *Handler) trace(w http.ResponseWriter, r *http.Request) {
	var body struct{ Q string }
	if !server.DecodeJSON(w, r, &body) {
		return
	}
	server.AuditFrom(r.Context()).Object = truncate(strings.TrimSpace(body.Q), 64)
	p, err := parseRequest(body.Q, h.Now())
	if err != nil {
		var se *query.SyntaxError
		if errors.As(err, &se) {
			server.WriteError(w, 400, "query_syntax", se.Msg, server.WithField("q"), server.WithPos(se.Pos))
			return
		}
		webcore.Internal(w, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	h.respond(ctx, w, p)
}

// truncate cắt s còn tối đa n ký tự (rune).
func truncate(s string, n int) string {
	rs := []rune(s)
	if len(rs) <= n {
		return s
	}
	return string(rs[:n])
}

// respond chọn target, chạy trace và ghi phản hồi single/multi.
func (h *Handler) respond(ctx context.Context, w http.ResponseWriter, p *params) {
	ts, err := h.targets(ctx, p)
	if err != nil {
		webcore.Internal(w, err)
		return
	}
	if len(ts) > maxHosts {
		server.WriteError(w, 400, "too_many_hosts", "Truy vấn khớp quá 200 host; hãy thu hẹp điều kiện host.", server.WithField("q"))
		return
	}
	if p.HostOp == "=" && len(ts) == 0 {
		server.WriteError(w, 404, "not_found", "Không tìm thấy host.")
		return
	}
	runs := h.runAll(ctx, ts, p)
	if p.HostOp == "=" {
		server.WriteJSON(w, 200, h.single(ctx, runs[0], p))
		return
	}
	server.WriteJSON(w, 200, h.multi(runs, p))
}

// targets chọn server theo điều kiện host (không có host → mọi server active); lấy tối đa maxHosts+1.
func (h *Handler) targets(ctx context.Context, p *params) ([]target, error) {
	sql := `SELECT server_id, coalesce(nullif(dcim_name,''), host(ip)), host(ip) FROM server WHERE status='active'`
	var args []any
	switch p.HostOp {
	case "=":
		sql += ` AND (lower(coalesce(nullif(dcim_name,''), host(ip)))=lower($1) OR host(ip)=$1)`
		args = append(args, p.HostVal)
	case "LIKE":
		sql += ` AND (upper(coalesce(nullif(dcim_name,''), host(ip))) LIKE upper($1) OR host(ip) LIKE $1)`
		args = append(args, p.HostVal)
	}
	rows, err := h.Core.Pool.Query(ctx, sql+` ORDER BY 2, 1 LIMIT 201`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []target
	for rows.Next() {
		var t target
		if err := rows.Scan(&t.ServerID, &t.Name, &t.IP); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// emptyConfig là cấu hình rỗng: Trace không dùng policy config nên chỉ cần để adapter điền metadata.
func emptyConfig() configrepo.ConfigRef {
	return configrepo.ConfigRef{Config: &policyconfig.Config{}}
}
