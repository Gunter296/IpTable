package audit

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Filter là bộ lọc truy vấn audit_log (actor/object tìm chứa; action/result khớp đúng).
type Filter struct {
	Actor, Action, Result, Object string
	From, To                      *time.Time // [From, To)
}

// Row là một dòng audit đã đọc.
type Row struct {
	ID                                  int64
	At                                  time.Time
	Actor, Role, Action, Object, Result string
	IP                                  string
}

// ValidResult kiểm tra giá trị result hợp lệ (rỗng = không lọc).
func ValidResult(s string) bool {
	return s == "" || s == ResultOK || s == ResultDenied || s == ResultError
}

// escapeLike thoát ký tự đặc biệt của LIKE.
func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// where dựng mệnh đề WHERE và tham số từ bộ lọc.
func (f Filter) where() (string, []any) {
	var conds []string
	var args []any
	add := func(c string, v any) {
		args = append(args, v)
		conds = append(conds, strings.ReplaceAll(c, "?", fmt.Sprintf("$%d", len(args))))
	}
	if f.Actor != "" {
		add(`coalesce(actor,'') ILIKE ?`, "%"+escapeLike(f.Actor)+"%")
	}
	if f.Object != "" {
		add(`coalesce(object,'') ILIKE ?`, "%"+escapeLike(f.Object)+"%")
	}
	if f.Action != "" {
		add(`action = ?`, f.Action)
	}
	if f.Result != "" {
		add(`result = ?`, f.Result)
	}
	if f.From != nil {
		add(`at >= ?`, *f.From)
	}
	if f.To != nil {
		add(`at < ?`, *f.To)
	}
	if len(conds) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

const selectCols = `SELECT audit_id, at, coalesce(actor,''), coalesce(actor_role,''), action, coalesce(object,''), result, coalesce(host(ip),'') FROM audit_log`

// Count đếm số dòng khớp bộ lọc.
func Count(ctx context.Context, pool *pgxpool.Pool, f Filter) (int, error) {
	w, args := f.where()
	var n int
	err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_log`+w, args...).Scan(&n)
	return n, err
}

// Query trả một trang dòng khớp, mới nhất trước.
func Query(ctx context.Context, pool *pgxpool.Pool, f Filter, limit, offset int) ([]Row, error) {
	w, args := f.where()
	args = append(args, limit, offset)
	rows, err := pool.Query(ctx, selectCols+w+fmt.Sprintf(` ORDER BY at DESC, audit_id DESC LIMIT $%d OFFSET $%d`, len(args)-1, len(args)), args...)
	return collect(rows, err)
}

// collect đọc mọi dòng từ rows.
func collect(rows pgx.Rows, err error) ([]Row, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Row{}
	for rows.Next() {
		var r Row
		if err := rows.Scan(&r.ID, &r.At, &r.Actor, &r.Role, &r.Action, &r.Object, &r.Result, &r.IP); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Each duyệt mọi dòng khớp (mới nhất trước) bằng con trỏ, gọi fn từng dòng; dùng cho xuất CSV.
func Each(ctx context.Context, pool *pgxpool.Pool, f Filter, fn func(Row) error) error {
	w, args := f.where()
	rows, err := pool.Query(ctx, selectCols+w+` ORDER BY at DESC, audit_id DESC`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var r Row
		if err := rows.Scan(&r.ID, &r.At, &r.Actor, &r.Role, &r.Action, &r.Object, &r.Result, &r.IP); err != nil {
			return err
		}
		if err := fn(r); err != nil {
			return err
		}
	}
	return rows.Err()
}
