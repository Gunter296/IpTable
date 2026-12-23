package ops

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"

	"itablev2/engine/internal/web/server"
	"itablev2/engine/internal/web/webcore"
)

// errExpr là biểu thức SQL loại lỗi của file (NULL nếu không phải lỗi).
const errExpr = `CASE WHEN f.status='failed' THEN coalesce(f.fail_reason, f.error_kind, 'failed')
	WHEN f.status IN ('rejected_stale','collection_failed') THEN f.status END`

// errStatuses là các trạng thái file được coi là lỗi (mặc định của danh sách).
const errStatuses = `('failed','rejected_stale','collection_failed')`

// validStatus là tập giá trị status hợp lệ của bộ lọc.
var validStatus = map[string]bool{"queued": true, "processing": true, "loaded": true, "collection_failed": true,
	"skipped_duplicate": true, "rejected_stale": true, "failed": true}

// fileFilter là bộ lọc danh sách file của một đợt.
type fileFilter struct {
	Status, ErrorType, Server string
}

// where dựng mệnh đề WHERE (alias f: ingest_file, s: server) và tham số; $1 là batch_id.
func (f fileFilter) where(withStatus, withType bool) (string, []any) {
	conds, args := []string{"f.batch_id=$1"}, []any{nil}
	add := func(c string, v any) {
		args = append(args, v)
		conds = append(conds, strings.ReplaceAll(c, "?", fmt.Sprintf("$%d", len(args))))
	}
	if withStatus {
		switch {
		case f.Status == "all":
		case validStatus[f.Status]:
			add("f.status = ?", f.Status)
		default:
			conds = append(conds, "f.status IN "+errStatuses)
		}
	}
	if withType && f.ErrorType != "" {
		add("("+errExpr+") = ?", f.ErrorType)
	}
	if f.Server != "" {
		add(`(coalesce(s.dcim_name, f.header_hostname, '') ILIKE ? OR host(f.server_ip) ILIKE ?)`, "%"+escapeLike(f.Server)+"%")
	}
	return strings.Join(conds, " AND "), args
}

// escapeLike thoát ký tự đặc biệt của LIKE.
func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

const fileFrom = ` FROM ingest_file f LEFT JOIN server s ON s.ip = f.server_ip `

// fileItem là một dòng danh sách file.
type fileItem struct {
	ID          string  `json:"id"`
	Server      string  `json:"server"`
	Status      string  `json:"status"`
	Attempts    int     `json:"attempts"`
	ErrorType   *string `json:"error_type"`
	LastError   *string `json:"last_error"`
	Requeueable bool    `json:"requeueable"`
}

// batchExists kiểm tra đợt tồn tại; ghi 404 nếu không.
func (h *Handler) batchExists(w http.ResponseWriter, ctx context.Context, id string) bool {
	var n int
	if err := h.Core.Pool.QueryRow(ctx, `SELECT count(*) FROM ingest_batch WHERE batch_id=$1`, id).Scan(&n); err != nil {
		webcore.Internal(w, err)
		return false
	}
	if n == 0 {
		server.WriteError(w, 404, "not_found", "Không tìm thấy đợt.")
		return false
	}
	return true
}

// files xử lý GET /api/batches/{id}/files?status&error_type&server&page.
func (h *Handler) files(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !h.batchExists(w, r.Context(), id) {
		return
	}
	q := r.URL.Query()
	f := fileFilter{Status: q.Get("status"), ErrorType: q.Get("error_type"), Server: strings.TrimSpace(q.Get("server"))}
	pg := server.ParsePage(r, 50)
	cond, args := f.where(true, true)
	args[0] = id
	var total int
	if err := h.Core.Pool.QueryRow(r.Context(), `SELECT count(*)`+fileFrom+`WHERE `+cond, args...).Scan(&total); err != nil {
		webcore.Internal(w, err)
		return
	}
	items, err := h.fileItems(r.Context(), cond, args, pg)
	if err == nil {
		var types []map[string]any
		if types, err = h.errorTypes(r.Context(), id, f); err == nil {
			server.WriteJSON(w, 200, map[string]any{"items": items, "total": total, "page": pg.Page, "page_size": pg.Size, "error_types": types})
			return
		}
	}
	webcore.Internal(w, err)
}

// fileItems đọc một trang file.
func (h *Handler) fileItems(ctx context.Context, cond string, args []any, pg server.Page) ([]fileItem, error) {
	args = append(args, pg.Size, pg.Offset())
	rows, err := h.Core.Pool.Query(ctx, `SELECT f.file_id, coalesce(nullif(s.dcim_name,''), nullif(f.header_hostname,''), f.file_name, ''), coalesce(host(f.server_ip),''),
		f.status, f.attempts, `+errExpr+`, coalesce(f.error, f.fail_reason)`+fileFrom+`WHERE `+cond+
		fmt.Sprintf(` ORDER BY f.file_id LIMIT $%d OFFSET $%d`, len(args)-1, len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []fileItem{}
	for rows.Next() {
		var it fileItem
		var id int64
		var name, ip string
		if err := rows.Scan(&id, &name, &ip, &it.Status, &it.Attempts, &it.ErrorType, &it.LastError); err != nil {
			return nil, err
		}
		it.ID, it.Server, it.Requeueable = fmt.Sprintf("BF-%d", id), serverText(name, ip), it.Status == "failed"
		out = append(out, it)
	}
	return out, rows.Err()
}

// serverText ghép "<tên> (<ip>)"; thiếu tên thì chỉ IP.
func serverText(name, ip string) string {
	switch {
	case name != "" && ip != "":
		return name + " (" + ip + ")"
	case name != "":
		return name
	}
	return ip
}

// errorTypes đếm loại lỗi trong các file lỗi của đợt (theo bộ lọc server).
func (h *Handler) errorTypes(ctx context.Context, batch string, f fileFilter) ([]map[string]any, error) {
	cond, args := fileFilter{Server: f.Server}.where(false, false)
	args[0] = batch
	rows, err := h.Core.Pool.Query(ctx, `SELECT `+errExpr+` AS t, count(*)`+fileFrom+`WHERE `+cond+
		` AND f.status IN `+errStatuses+` GROUP BY t ORDER BY count(*) DESC, t`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var t string
		var n int
		if err := rows.Scan(&t, &n); err != nil {
			return nil, err
		}
		out = append(out, map[string]any{"type": t, "count": n})
	}
	return out, rows.Err()
}

// requeueBody là thân POST requeue.
type requeueBody struct {
	FileIDs     []string `json:"file_ids"`
	AllMatching bool     `json:"all_matching"`
	Status      string   `json:"status"`
	ErrorType   string   `json:"error_type"`
	Server      string   `json:"server"`
}

// maxRequeue là số file tối đa một lần requeue.
const maxRequeue = 50000

// requeue xử lý POST /api/batches/{id}/requeue.
func (h *Handler) requeue(w http.ResponseWriter, r *http.Request) {
	var b requeueBody
	if !server.DecodeJSON(w, r, &b) {
		return
	}
	id := r.PathValue("id")
	if (!b.AllMatching && len(b.FileIDs) == 0) || len(b.FileIDs) > maxRequeue {
		server.WriteError(w, 400, "validation_error", "Vui lòng chọn file cần đưa lại hàng đợi.", server.WithField("file_ids"))
		return
	}
	if !h.batchExists(w, r.Context(), id) {
		return
	}
	asked, err := h.askedIDs(r.Context(), id, b)
	if err != nil {
		webcore.Internal(w, err)
		return
	}
	done, err := h.requeueTx(r.Context(), id, asked)
	if err != nil {
		webcore.Internal(w, err)
		return
	}
	server.AuditFrom(r.Context()).Object = fmt.Sprintf("batch:%s (%d files)", id, len(done))
	server.WriteJSON(w, 200, splitResult(asked, done))
}

// askedIDs trả danh sách id số được yêu cầu (theo file_ids hoặc theo bộ lọc khi all_matching).
func (h *Handler) askedIDs(ctx context.Context, batch string, b requeueBody) ([]int64, error) {
	if !b.AllMatching {
		out := []int64{}
		for _, s := range b.FileIDs {
			if n, ok := idNum(s, "BF-"); ok {
				out = append(out, n)
			}
		}
		return out, nil
	}
	cond, args := fileFilter{Status: b.Status, ErrorType: b.ErrorType, Server: strings.TrimSpace(b.Server)}.where(true, true)
	args[0] = batch
	rows, err := h.Core.Pool.Query(ctx, `SELECT f.file_id`+fileFrom+`WHERE `+cond+` ORDER BY f.file_id LIMIT `+fmt.Sprint(maxRequeue), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var n int64
		if err := rows.Scan(&n); err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

// requeueTx đưa các file `failed` về `queued` (chưa quét) và mở lại đợt completed thành waiting; trả id đã đưa lại.
func (h *Handler) requeueTx(ctx context.Context, batch string, ids []int64) ([]int64, error) {
	tx, err := h.Core.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1,$2)`, submitLockA, submitLockB); err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, `UPDATE ingest_file SET status='queued', attempts=0, error=NULL, error_stage=NULL, error_kind=NULL, fail_reason=NULL,
		claimed_at=NULL, claimed_by=NULL, next_attempt_at='infinity' WHERE batch_id=$1 AND file_id = ANY($2) AND status='failed' RETURNING file_id`, batch, ids)
	if err != nil {
		return nil, err
	}
	var done []int64
	for rows.Next() {
		var n int64
		if err := rows.Scan(&n); err != nil {
			rows.Close()
			return nil, err
		}
		done = append(done, n)
	}
	rows.Close()
	if len(done) > 0 {
		if _, err := tx.Exec(ctx, `UPDATE ingest_batch SET status='waiting', completed_at=NULL, finished_at=NULL WHERE batch_id=$1 AND status='completed'`, batch); err != nil {
			return nil, err
		}
	}
	return done, tx.Commit(ctx)
}

// splitResult chia danh sách yêu cầu thành requeued/skipped (theo id "BF-n").
func splitResult(asked, done []int64) map[string]any {
	ok := map[int64]bool{}
	req := []string{}
	for _, n := range done {
		ok[n] = true
		req = append(req, fmt.Sprintf("BF-%d", n))
	}
	skipped := []string{}
	for _, n := range asked {
		if !ok[n] {
			skipped = append(skipped, fmt.Sprintf("BF-%d", n))
		}
	}
	return map[string]any{"requeued": req, "skipped": skipped}
}

// forceClose xử lý POST /api/batches/{id}/force-close (D-068): việc dở → failed, ghi người đóng.
func (h *Handler) forceClose(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	server.AuditFrom(r.Context()).Object = "batch:" + id
	tx, err := h.Core.Pool.Begin(r.Context())
	if err != nil {
		webcore.Internal(w, err)
		return
	}
	defer func() { _ = tx.Rollback(r.Context()) }()
	code, err := h.forceCloseTx(r.Context(), tx, id, actor(r))
	switch {
	case err != nil:
		webcore.Internal(w, err)
	case code == 404:
		server.WriteError(w, 404, "not_found", "Không tìm thấy đợt.")
	case code == 409:
		server.WriteError(w, 409, "batch_completed", "Đợt đã hoàn tất, không thể đóng cưỡng bức.")
	default:
		if err := tx.Commit(r.Context()); err != nil {
			webcore.Internal(w, err)
			return
		}
		server.WriteJSON(w, 200, map[string]bool{"ok": true})
	}
}

// forceCloseTx thực hiện đóng cưỡng bức trong tx; trả 404/409 khi không áp dụng được, 0 khi thành công.
func (h *Handler) forceCloseTx(ctx context.Context, tx pgx.Tx, id, by string) (int, error) {
	var status string
	err := tx.QueryRow(ctx, `SELECT status FROM ingest_batch WHERE batch_id=$1 FOR UPDATE`, id).Scan(&status)
	if err == pgx.ErrNoRows {
		return 404, nil
	}
	if err != nil {
		return 0, err
	}
	if status == "completed" {
		return 409, nil
	}
	ft, err := tx.Exec(ctx, `UPDATE ingest_file SET status='failed', error_kind='permanent', fail_reason='batch_force_closed',
		next_attempt_at=NULL, claimed_at=NULL WHERE batch_id=$1 AND status IN ('queued','processing')`, id)
	if err != nil {
		return 0, err
	}
	et, err := tx.Exec(ctx, `UPDATE eval_queue SET status='failed', error='batch_force_closed', error_kind='permanent',
		finished_at=now(), claimed_at=NULL WHERE batch_id=$1 AND status IN ('pending','running')`, id)
	if err != nil {
		return 0, err
	}
	if _, err := tx.Exec(ctx, `UPDATE ingest_batch SET force_closed_by=$2 WHERE batch_id=$1`, id, by); err != nil {
		return 0, err
	}
	payload, _ := json.Marshal(map[string]any{"by": by, "files_failed": ft.RowsAffected(), "evals_failed": et.RowsAffected()})
	_, err = tx.Exec(ctx, `INSERT INTO ops_event(kind,severity,batch_id,payload) VALUES ('batch_force_closed','warning',$1,$2)`, id, payload)
	return 0, err
}
