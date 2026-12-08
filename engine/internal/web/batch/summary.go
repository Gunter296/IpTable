package batch

import (
	"context"
	"net/http"
	"time"

	"itablev2/engine/internal/web/server"
	"itablev2/engine/internal/web/webcore"
)

// Summary là phản hồi Tổng quan.
type Summary struct {
	Batch    webcore.Batch     `json:"batch"`
	Cards    map[string]int    `json:"cards"`
	Bands    map[string]int    `json:"score_bands"`
	TopHosts []webcore.HostObj `json:"top_hosts"`
	Trend    []TrendPoint      `json:"trend"`
	Notices  map[string]int    `json:"notices"`
}

// TrendPoint là một điểm xu hướng theo đợt.
type TrendPoint struct {
	Batch         string `json:"batch"`
	HighHosts     int    `json:"high_hosts"`
	CriticalHosts int    `json:"critical_hosts"`
}

// build ghép các phần của Tổng quan.
func (h *Handler) build(r *http.Request, b webcore.Batch) (*Summary, error) {
	ctx := r.Context()
	all, _, err := h.Core.ListHosts(ctx, b, webcore.HostFilter{OrderTop: true})
	if err != nil {
		return nil, err
	}
	s := &Summary{Batch: b, Bands: map[string]int{"low": 0, "medium": 0, "high": 0, "critical": 0},
		TopHosts: []webcore.HostObj{}, Notices: map[string]int{}}
	partial, absent := 0, 0
	for _, x := range all {
		switch x.Data {
		case "absent":
			absent++
			continue
		case "partial":
			partial++
		}
		s.Bands[lower(x.Band)]++
		if len(s.TopHosts) < 10 {
			s.TopHosts = append(s.TopHosts, x)
		}
	}
	if s.Cards, err = h.cards(ctx, b); err != nil {
		return nil, err
	}
	if s.Trend, err = h.trend(ctx, b); err != nil {
		return nil, err
	}
	s.Notices["partial"], s.Notices["absent"] = partial, absent
	if err := h.notices(ctx, b, s.Notices); err != nil {
		return nil, err
	}
	return s, nil
}

// lower hạ chữ thường ASCII.
func lower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

// cards đếm finding critical/high (không có ngoại lệ) và whitelisted (D-108).
func (h *Handler) cards(ctx context.Context, b webcore.Batch) (map[string]int, error) {
	var cr, hi, wl int
	err := h.Core.Pool.QueryRow(ctx, `SELECT
		count(*) FILTER (WHERE f.severity='critical' AND NOT x),
		count(*) FILTER (WHERE f.severity='high' AND NOT x),
		count(*) FILTER (WHERE x)
		FROM (SELECT f.*, `+webcore.ExceptionActive("f", "$2")+` AS x FROM batch_open_finding f WHERE f.batch_id=$1) f`,
		b.ID, b.Completed).Scan(&cr, &hi, &wl)
	return map[string]int{"critical": cr, "high": hi, "whitelisted": wl}, err
}

// trend trả ≤8 đợt gần nhất (cũ → mới) với số host hạng High và Critical (D-075).
func (h *Handler) trend(ctx context.Context, b webcore.Batch) ([]TrendPoint, error) {
	bands := h.Core.ActiveBands(ctx)
	rows, err := h.Core.Pool.Query(ctx, `SELECT x.completed_at,
		count(*) FILTER (WHERE s.host_score >= $2 AND s.host_score < $3), count(*) FILTER (WHERE s.host_score >= $3)
		FROM (SELECT batch_id, completed_at FROM ingest_batch WHERE status='completed' AND completed_at <= $1
		      ORDER BY completed_at DESC LIMIT 8) x
		LEFT JOIN batch_server_summary s USING (batch_id) GROUP BY x.batch_id, x.completed_at ORDER BY x.completed_at`,
		b.Completed, bands.High, bands.Critical)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TrendPoint{}
	for rows.Next() {
		var p TrendPoint
		var at time.Time
		if err := rows.Scan(&at, &p.HighHosts, &p.CriticalHosts); err != nil {
			return nil, err
		}
		p.Batch = at.In(server.Saigon()).Format("02/01")
		out = append(out, p)
	}
	return out, rows.Err()
}

// notices bổ sung collection_failed và exceptions_expiring_14d.
func (h *Handler) notices(ctx context.Context, b webcore.Batch, n map[string]int) error {
	var cf, ex int
	if err := h.Core.Pool.QueryRow(ctx, `SELECT coalesce(collection_failed,0) FROM ingest_batch WHERE batch_id=$1`, b.ID).Scan(&cf); err != nil {
		return err
	}
	err := h.Core.Pool.QueryRow(ctx, `SELECT count(*) FROM finding_exception WHERE revoked_at IS NULL
		AND expires_at >= $1::date AND expires_at <= $1::date + 14`, b.Completed).Scan(&ex)
	n["collection_failed"], n["exceptions_expiring_14d"] = cf, ex
	return err
}
