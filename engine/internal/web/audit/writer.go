// Package audit ghi và truy vấn audit_log (D-092, D-093, D-194, D-214).
package audit

import (
	"context"
	"encoding/json"
	"net"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Kết quả hợp lệ của một dòng audit.
const (
	ResultOK     = "ok"
	ResultDenied = "denied"
	ResultError  = "error"
)

// Entry là một dòng audit cần ghi.
type Entry struct {
	Actor  string
	Role   string
	Action string
	Object string
	Result string
	IP     string
	Detail map[string]any
}

// Writer ghi audit_log; không bao giờ ghi mật khẩu hay secret (người gọi chỉ truyền đối tượng).
type Writer struct {
	Pool *pgxpool.Pool
}

// Write chèn một dòng; lỗi ghi được trả về để người gọi quyết định (middleware chỉ log).
func (w *Writer) Write(ctx context.Context, e Entry) error {
	var actor, role any
	if e.Actor != "" {
		actor = e.Actor
	}
	if e.Role != "" {
		role = e.Role
	}
	var ip any
	if p := net.ParseIP(e.IP); p != nil {
		ip = p.String()
	}
	var detail any
	if len(e.Detail) > 0 {
		b, _ := json.Marshal(e.Detail)
		detail = string(b)
	}
	_, err := w.Pool.Exec(ctx, `INSERT INTO audit_log(actor, actor_role, action, object, result, ip, detail)
		VALUES ($1,$2,$3,$4,$5,$6::inet,$7::jsonb)`, actor, role, e.Action, e.Object, e.Result, ip, detail)
	return err
}
