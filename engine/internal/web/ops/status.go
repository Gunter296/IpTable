package ops

import (
	"context"
	"net/http"
	"strings"
	"syscall"
	"time"

	"itablev2/engine/internal/web/server"
	"itablev2/engine/internal/web/webcore"
)

// scheduleKey là khoá ops_setting của công tắc dọn dẹp (cùng Ingestion).
const scheduleKey = "maintenance.schedule_enabled"

// staleClaim là ngưỡng coi một claim còn "sống" (heartbeat, D-070).
const staleClaim = 120 * time.Second

// workerObj là trạng thái một nhóm worker.
type workerObj struct {
	Name         string `json:"name"`
	Status       string `json:"status"`
	Processed24h int    `json:"processed_24h"`
	MemMB        int    `json:"mem_mb"`
}

// scheduleEnabled đọc công tắc dọn dẹp (mặc định bật).
func (h *Handler) scheduleEnabled(ctx context.Context) bool {
	var v *bool
	err := h.Core.Pool.QueryRow(ctx, `SELECT (value #>> '{}')::boolean FROM ops_setting WHERE key=$1`, scheduleKey).Scan(&v)
	return err != nil || v == nil || *v
}

// nextRun trả lần dọn dẹp kế tiếp theo giờ HH:MM hằng ngày (giờ Sài Gòn).
func (h *Handler) nextRun() string {
	now := h.Now().In(server.Saigon())
	hh, mm := 2, 0
	if t, err := time.Parse("15:04", h.Cfg.MaintDailyAt); err == nil {
		hh, mm = t.Hour(), t.Minute()
	}
	n := time.Date(now.Year(), now.Month(), now.Day(), hh, mm, 0, 0, server.Saigon())
	if !n.After(now) {
		n = n.AddDate(0, 0, 1)
	}
	return server.DisplayTime(n)
}

// workers dựng trạng thái nhóm worker nạp và đánh giá từ claim/heartbeat trong DB.
func (h *Handler) workers(ctx context.Context) ([]workerObj, error) {
	out := make([]workerObj, 0, 2)
	cut := h.Now().Add(-staleClaim)
	specs := []struct{ name, sql string }{
		{"load", `SELECT count(*) FILTER (WHERE status IN ('loaded','collection_failed') AND claimed_at > $1::timestamptz - interval '24 hours'),
			count(*) FILTER (WHERE status='processing' AND claimed_at > $1), count(*) FILTER (WHERE status='queued' AND next_attempt_at <= $1::timestamptz) FROM ingest_file`},
		{"eval", `SELECT count(*) FILTER (WHERE status='done' AND finished_at > $1::timestamptz - interval '24 hours'),
			count(*) FILTER (WHERE status='running' AND claimed_at > $1), count(*) FILTER (WHERE status='pending') FROM eval_queue`},
	}
	for _, sp := range specs {
		var done, active, backlog int
		if err := h.Core.Pool.QueryRow(ctx, sp.sql, cut).Scan(&done, &active, &backlog); err != nil {
			return nil, err
		}
		st := "ok"
		if active == 0 && backlog > 0 {
			st = "stalled"
		}
		out = append(out, workerObj{Name: sp.name, Status: st, Processed24h: done})
	}
	return out, nil
}

// diskUsage trả (đã dùng, tổng) theo GB của phân vùng chứa thư mục nhận; (0,0) nếu không đọc được.
func diskUsage(dir string) (float64, float64) {
	var st syscall.Statfs_t
	if dir == "" || syscall.Statfs(dir, &st) != nil {
		return 0, 0
	}
	const gb = 1 << 30
	total := float64(st.Blocks) * float64(st.Bsize) / gb
	free := float64(st.Bavail) * float64(st.Bsize) / gb
	return float64(int((total-free)*10+0.5)) / 10, float64(int(total*10+0.5)) / 10
}

// status xử lý GET /api/ops/status.
func (h *Handler) status(w http.ResponseWriter, r *http.Request) {
	ws, err := h.workers(r.Context())
	if err != nil {
		webcore.Internal(w, err)
		return
	}
	var unacked int
	if err := h.Core.Pool.QueryRow(r.Context(), `SELECT count(*) FROM ops_event WHERE acknowledged_at IS NULL AND severity IN ('error','warning')`).Scan(&unacked); err != nil {
		webcore.Internal(w, err)
		return
	}
	enabled := h.scheduleEnabled(r.Context())
	var next any
	if enabled {
		next = h.nextRun()
	}
	used, total := diskUsage(h.Cfg.InboxDir)
	server.WriteJSON(w, 200, map[string]any{"workers": ws, "cleanup": map[string]any{"enabled": enabled, "next_run": next},
		"inbox_disk": map[string]any{"used_gb": used, "total_gb": total}, "unacked_count": unacked})
}

// cleanupToggle xử lý POST /api/ops/cleanup-toggle {enabled}: ghi ops_setting + ops_event như Ingestion.
func (h *Handler) cleanupToggle(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Enabled *bool `json:"enabled"`
	}
	if !server.DecodeJSON(w, r, &b) {
		return
	}
	if b.Enabled == nil {
		server.WriteError(w, 400, "validation_error", "Thiếu giá trị enabled.", server.WithField("enabled"))
		return
	}
	kind := "maintenance_schedule_resumed"
	if !*b.Enabled {
		kind = "maintenance_schedule_paused"
	}
	server.AuditFrom(r.Context()).Object = strings.TrimPrefix(kind, "maintenance_schedule_")
	if err := h.setSchedule(r.Context(), *b.Enabled, kind, actor(r)); err != nil {
		webcore.Internal(w, err)
		return
	}
	server.WriteJSON(w, 200, map[string]bool{"enabled": *b.Enabled})
}

// setSchedule ghi công tắc và sự kiện trong một giao dịch.
func (h *Handler) setSchedule(ctx context.Context, enabled bool, kind, by string) error {
	tx, err := h.Core.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `INSERT INTO ops_setting(key,value,updated_at,updated_by) VALUES ($1,to_jsonb($2::boolean),now(),$3)
		ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, updated_at=now(), updated_by=EXCLUDED.updated_by`, scheduleKey, enabled, by); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO ops_event(kind,severity,payload) VALUES ($1,'info',jsonb_build_object('by',$2::text))`, kind, by); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
