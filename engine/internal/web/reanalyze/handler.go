// Package reanalyze xếp hàng Phân tích lại host vào eval_queue (scope='reanalyze', D-217).
package reanalyze

import (
	"context"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"

	"itablev2/engine/internal/web/server"
	"itablev2/engine/internal/web/webcore"
)

// maxHosts là số host tối đa mỗi yêu cầu.
const maxHosts = 500

// Handler là nhóm API Phân tích lại.
type Handler struct {
	Core *webcore.Store
}

// Skipped là host bị bỏ qua kèm lý do.
type Skipped struct {
	Host   string `json:"host"`
	Reason string `json:"reason"`
}

// Register đăng ký POST /api/hosts/reanalyze (operator).
func Register(s *server.Server, core *webcore.Store) {
	h := &Handler{Core: core}
	s.Handle("POST /api/hosts/reanalyze", server.Route{MinRole: server.RoleOperator, Action: "reanalyze_hosts"}, h.post)
}

// post xử lý POST /api/hosts/reanalyze {hosts[], batch?}.
func (h *Handler) post(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Hosts []string `json:"hosts"`
		Batch string   `json:"batch"`
	}
	if !server.DecodeJSON(w, r, &b) {
		return
	}
	if len(b.Hosts) == 0 || len(b.Hosts) > maxHosts {
		server.WriteError(w, 400, "validation_error", "Danh sách host phải có từ 1 đến 500 phần tử.", server.WithField("hosts"))
		return
	}
	batch, err := h.Core.Resolve(r.Context(), b.Batch)
	if err != nil {
		server.WriteError(w, 404, "not_found", "Không tìm thấy đợt.")
		return
	}
	if !batch.IsLatest {
		server.WriteError(w, 409, "latest_batch_only", "Chỉ được phép Phân tích lại khi đang xem đợt mới nhất.")
		return
	}
	queued, skipped, err := h.enqueue(r.Context(), batch.ID, uniq(b.Hosts), server.CurrentUser(r.Context()).ID)
	if err != nil {
		webcore.Internal(w, err)
		return
	}
	server.AuditFrom(r.Context()).Object = strings.Join(queued, ",")
	server.WriteJSON(w, 200, map[string]any{"queued": queued, "skipped": skipped})
}

// uniq loại host trùng, giữ thứ tự.
func uniq(in []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, s := range in {
		if s = strings.TrimSpace(s); s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// enqueue xếp từng host trong một giao dịch; khoá advisory tránh hai yêu cầu cùng chèn.
func (h *Handler) enqueue(ctx context.Context, batchID string, hosts []string, uid int64) ([]string, []Skipped, error) {
	tx, err := h.Core.Pool.Begin(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(7404)`); err != nil {
		return nil, nil, err
	}
	queued, skipped := []string{}, []Skipped{}
	for _, name := range hosts {
		reason, err := h.one(ctx, tx, batchID, name, uid)
		if err != nil {
			return nil, nil, err
		}
		if reason != "" {
			skipped = append(skipped, Skipped{Host: name, Reason: reason})
		} else {
			queued = append(queued, name)
		}
	}
	return queued, skipped, tx.Commit(ctx)
}

const findSQL = `
SELECT s.server_id, (SELECT sn.snapshot_id FROM snapshot sn WHERE sn.server_id=s.server_id AND sn.batch_id=$1
                      ORDER BY sn.collected_at DESC LIMIT 1),
  EXISTS (SELECT 1 FROM eval_queue q WHERE q.server_id=s.server_id AND q.scope='reanalyze' AND q.status IN ('pending','running'))
FROM server s WHERE s.status='active' AND (s.dcim_name=$2 OR host(s.ip)=$2)
  AND EXISTS (SELECT 1 FROM batch_server_summary b WHERE b.batch_id=$1 AND b.server_id=s.server_id)
ORDER BY s.server_id LIMIT 1`

// one xếp hàng một host; trả lý do bỏ qua hoặc "" nếu đã xếp.
func (h *Handler) one(ctx context.Context, tx pgx.Tx, batchID, name string, uid int64) (string, error) {
	var sid int64
	var snap *int64
	var queued bool
	err := tx.QueryRow(ctx, findSQL, batchID, name).Scan(&sid, &snap, &queued)
	switch {
	case err == pgx.ErrNoRows:
		return "not_found", nil
	case err != nil:
		return "", err
	case queued:
		return "already_queued", nil
	case snap == nil:
		return "no_snapshot", nil
	}
	_, err = tx.Exec(ctx, `
WITH cv AS (SELECT config_version_id FROM risk_config_version WHERE status='active'),
 q AS (INSERT INTO eval_queue(server_id,snapshot_id,batch_id,scope,force,config_version_id)
       SELECT $1,$2,$3,'reanalyze',true,(SELECT config_version_id FROM cv) RETURNING 1)
INSERT INTO host_reanalysis(server_id,batch_id,snapshot_id,requested_by,config_version_id)
SELECT $1,$3,$2,$4,(SELECT config_version_id FROM cv)`, sid, *snap, batchID, uid)
	return "", err
}
