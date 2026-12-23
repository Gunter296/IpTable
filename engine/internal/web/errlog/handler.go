// Package errlog phục vụ nhật ký lỗi (D-281): danh sách lỗi theo đợt/nguồn/bước/host và chi tiết một lỗi
// (traceback Python, stack Go, đuôi log Engine, ngữ cảnh) để người vận hành biết nạp/đánh giá sai ở đâu, vì sao.
package errlog

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"itablev2/engine/internal/web/server"
	"itablev2/engine/internal/web/webcore"
)

// sources là các nguồn lỗi hợp lệ (khớp CHECK của bảng error_log).
var sources = map[string]bool{"ingest_file": true, "eval_queue": true, "worker": true, "web": true}

// Handler là nhóm API nhật ký lỗi.
type Handler struct {
	Core *webcore.Store
}

// Register đăng ký endpoint (từ operator trở lên, cùng quyền với sự kiện vận hành).
func Register(s *server.Server, core *webcore.Store) {
	h := &Handler{Core: core}
	op := server.Route{MinRole: server.RoleOperator}
	s.Handle("GET /api/errors", op, h.list)
	s.Handle("GET /api/errors/{id}", op, h.get)
}

// Item là một dòng danh sách lỗi.
type Item struct {
	ID        string  `json:"id"`
	At        string  `json:"at"`
	Source    string  `json:"source"`
	Stage     string  `json:"stage"`
	ErrorType *string `json:"error_type"`
	ErrorKind *string `json:"error_kind"`
	Message   string  `json:"message"`
	BatchID   *string `json:"batch_id"`
	Host      *string `json:"host"`
	FileName  *string `json:"file_name"`
	Attempt   *int    `json:"attempt"`
	JobID     *int64  `json:"job_id"`
}

// Detail là một lỗi đầy đủ: thêm snapshot và `detail` (traceback/stack, stderr_tail, command, request_id…).
type Detail struct {
	Item
	SnapshotID *int64          `json:"snapshot_id"`
	Detail     json.RawMessage `json:"detail"`
}

// filter là bộ lọc danh sách lỗi.
type filter struct {
	Batch, Source, Stage, Server, Q string
	JobID                           *int64
}

// parseFilter đọc bộ lọc từ query; nguồn sai hoặc job_id không phải số -> lỗi 400.
func parseFilter(r *http.Request) (filter, error) {
	q := r.URL.Query()
	f := filter{Batch: q.Get("batch"), Source: q.Get("source"), Stage: strings.TrimSpace(q.Get("stage")),
		Server: strings.TrimSpace(q.Get("server")), Q: strings.TrimSpace(q.Get("q"))}
	if f.Source != "" && !sources[f.Source] {
		return f, errors.New("source")
	}
	if v := q.Get("job_id"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return f, errors.New("job_id")
		}
		f.JobID = &n
	}
	return f, nil
}

// where dựng mệnh đề WHERE (alias e: error_log, s: server) và tham số.
func (f filter) where() (string, []any) {
	conds, args := []string{"true"}, []any{}
	add := func(c string, v any) {
		args = append(args, v)
		conds = append(conds, strings.ReplaceAll(c, "?", fmt.Sprintf("$%d", len(args))))
	}
	if f.Batch != "" {
		add("e.batch_id = ?", f.Batch)
	}
	if f.Source != "" {
		add("e.source = ?", f.Source)
	}
	if f.Stage != "" {
		add(`e.stage LIKE ? ESCAPE '\'`, escapeLike(f.Stage)+"%")
	}
	if f.Server != "" {
		add(`(coalesce(s.dcim_name,'') ILIKE ? OR host(s.ip) ILIKE ? OR coalesce(e.file_name,'') ILIKE ?)`, "%"+escapeLike(f.Server)+"%")
	}
	if f.Q != "" {
		// q tìm trong thông điệp lỗi hoặc mã tra cứu (request_id) mà người dùng thấy trên lỗi 500.
		add("(e.message ILIKE ? OR coalesce(e.detail->>'request_id','') ILIKE ?)", "%"+escapeLike(f.Q)+"%")
	}
	if f.JobID != nil {
		add("e.job_id = ?", *f.JobID)
	}
	return strings.Join(conds, " AND "), args
}

// escapeLike thoát ký tự đặc biệt của LIKE.
func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

const fromSQL = ` FROM error_log e LEFT JOIN server s ON s.server_id = e.server_id `

const itemCols = `e.error_id, e.created_at, e.source, e.stage, e.error_type, e.error_kind, e.message, e.batch_id,
	coalesce(nullif(s.dcim_name,''), host(s.ip)), e.file_name, e.attempt, e.job_id`

// scanItem đọc các cột itemCols (+ cột thêm) thành Item.
func scanItem(row pgx.Row, extra ...any) (Item, error) {
	var it Item
	var id int64
	var at time.Time
	dest := append([]any{&id, &at, &it.Source, &it.Stage, &it.ErrorType, &it.ErrorKind, &it.Message, &it.BatchID,
		&it.Host, &it.FileName, &it.Attempt, &it.JobID}, extra...)
	if err := row.Scan(dest...); err != nil {
		return it, err
	}
	it.ID, it.At = fmt.Sprintf("ERR-%d", id), server.DisplayTime(at)
	return it, nil
}

// list xử lý GET /api/errors?batch&source&stage&server&q&job_id&page: lỗi mới nhất trước, kèm đếm theo bước.
func (h *Handler) list(w http.ResponseWriter, r *http.Request) {
	f, err := parseFilter(r)
	if err != nil {
		server.WriteError(w, 400, "validation_error", "Bộ lọc không hợp lệ.", server.WithField(err.Error()))
		return
	}
	pg := server.ParsePage(r, 20)
	cond, args := f.where()
	ctx := r.Context()
	var total int
	if err := h.Core.Pool.QueryRow(ctx, `SELECT count(*)`+fromSQL+`WHERE `+cond, args...).Scan(&total); err != nil {
		webcore.Internal(w, err)
		return
	}
	items, err := queryItems(ctx, h.Core.Pool, cond, args, pg)
	if err != nil {
		webcore.Internal(w, err)
		return
	}
	stages, err := stageCounts(ctx, h.Core.Pool, cond, args)
	if err != nil {
		webcore.Internal(w, err)
		return
	}
	server.WriteJSON(w, 200, map[string]any{"items": items, "total": total, "page": pg.Page, "page_size": pg.Size, "stages": stages})
}

// queryItems đọc một trang lỗi.
func queryItems(ctx context.Context, pool *pgxpool.Pool, cond string, args []any, pg server.Page) ([]Item, error) {
	args = append(args, pg.Size, pg.Offset())
	rows, err := pool.Query(ctx, `SELECT `+itemCols+fromSQL+`WHERE `+cond+
		fmt.Sprintf(` ORDER BY e.created_at DESC, e.error_id DESC LIMIT $%d OFFSET $%d`, len(args)-1, len(args)), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Item{}
	for rows.Next() {
		it, err := scanItem(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// stageCount là số lỗi của một bước (để thấy ngay bước nào hỏng nhiều nhất).
type stageCount struct {
	Stage string `json:"stage"`
	Count int    `json:"count"`
}

// stageCounts đếm lỗi theo bước trong cùng bộ lọc, tối đa 20 bước nhiều nhất.
func stageCounts(ctx context.Context, pool *pgxpool.Pool, cond string, args []any) ([]stageCount, error) {
	rows, err := pool.Query(ctx, `SELECT e.stage, count(*)`+fromSQL+`WHERE `+cond+` GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 20`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []stageCount{}
	for rows.Next() {
		var c stageCount
		if err := rows.Scan(&c.Stage, &c.Count); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// get xử lý GET /api/errors/{id}: một lỗi đầy đủ.
func (h *Handler) get(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(strings.TrimPrefix(r.PathValue("id"), "ERR-"), 10, 64)
	if err != nil {
		server.WriteError(w, 404, "not_found", "Không tìm thấy lỗi.")
		return
	}
	var d Detail
	var raw []byte
	row := h.Core.Pool.QueryRow(r.Context(), `SELECT `+itemCols+`, e.snapshot_id, coalesce(e.detail,'{}'::jsonb)`+fromSQL+
		`WHERE e.error_id = $1`, id)
	d.Item, err = scanItem(row, &d.SnapshotID, &raw)
	if errors.Is(err, pgx.ErrNoRows) {
		server.WriteError(w, 404, "not_found", "Không tìm thấy lỗi.")
		return
	}
	if err != nil {
		webcore.Internal(w, err)
		return
	}
	d.Detail = json.RawMessage(raw)
	server.WriteJSON(w, 200, d)
}

// Recorder ghi lỗi 500 của web vào error_log (nguồn `web`); dùng làm server.Deps.ErrorLog.
type Recorder struct {
	Pool *pgxpool.Pool
}

// Record chèn một dòng error_log; DB lỗi thì chỉ log stderr (không làm hỏng request đã trả).
func (rc *Recorder) Record(e server.WebError) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	stage := "web:" + e.Pattern
	if e.Pattern == "" {
		stage = "web:" + e.Method + " " + e.Path
	}
	detail, _ := json.Marshal(map[string]string{"request_id": e.RequestID, "method": e.Method, "path": e.Path, "user": e.User,
		"error_chain": e.Err.Error()})
	_, err := rc.Pool.Exec(ctx, `INSERT INTO error_log(source, stage, error_type, message, detail) VALUES ('web', $1, $2, $3, $4)`,
		stage, rootType(e.Err), truncate(e.Err.Error(), 2000), detail)
	if err != nil {
		server.Log.Error("không ghi được error_log", "request_id", e.RequestID, "error", err.Error())
	}
}

// rootType là kiểu Go của lỗi gốc trong chuỗi bọc (vd *pgconn.PgError).
func rootType(err error) string {
	for {
		u := errors.Unwrap(err)
		if u == nil {
			return fmt.Sprintf("%T", err)
		}
		err = u
	}
}

// truncate cắt chuỗi tối đa n ký tự (không cắt giữa ký tự UTF-8).
func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}
