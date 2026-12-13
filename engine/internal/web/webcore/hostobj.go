package webcore

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"itablev2/engine/internal/web/server"
)

// HostObj là đối tượng host trả cho Danh sách host, Tổng quan, v.v. (Task 5).
type HostObj struct {
	Host         string   `json:"host"`
	IP           string   `json:"ip"`
	Score        int      `json:"score"`
	Band         string   `json:"band"`
	Critical     int      `json:"critical"`
	High         int      `json:"high"`
	Med          int      `json:"med"`
	Rules        int      `json:"rules"`
	Labels       []string `json:"labels"`
	SnapshotAt   string   `json:"snapshot_at"`
	Data         string   `json:"data"`
	ReanalyzedAt *string  `json:"reanalyzed_at"`
	Reanalyzing  bool     `json:"reanalyzing"`
	Service      string   `json:"service,omitempty"` // nhãn service theo danh bạ IP; trống nếu không có

	ServerID   int64 `json:"-"`
	SnapshotID int64 `json:"-"`
}

// HostFilter là bộ lọc danh sách host.
type HostFilter struct {
	Band, Group, Data, Q string
	ServerID             int64   // >0: chỉ một server
	ServerIDs            []int64 // khác nil: chỉ các server này
	OrderTop             bool    // true: sắp theo điểm giảm dần
	PresentOnly          bool    // true: bỏ host vắng trong đợt
	Limit, Offset        int
}

// ExceptionActive là mệnh đề SQL: finding f (alias) có ngoại lệ còn hiệu lực tại ngày $dateParam.
func ExceptionActive(alias, dateParam string) string {
	return fmt.Sprintf(`EXISTS (SELECT 1 FROM finding_exception e WHERE e.server_id=%[1]s.server_id AND e.finding_key=%[1]s.finding_key
		AND e.revoked_at IS NULL AND e.expires_at >= (%[2]s::timestamptz)::date)`, alias, dateParam)
}

const hostSelect = `
SELECT s.server_id, coalesce(nullif(s.dcim_name,''), host(s.ip)) AS name, host(s.ip) AS ip,
  coalesce(s.extra->'labels','[]'::jsonb) AS labels, coalesce(b.host_score,0) AS score, (b.batch_id IS NOT NULL) AS present,
  coalesce(fc.crit,0) AS crit, coalesce(fc.high,0) AS high, coalesce(fc.med,0) AS med,
  coalesce(sn.snapshot_id,0) AS snap_id, sn.collected_at AS collected, coalesce(sn.capture_quality,'') AS cap_q, coalesce(sn.status,'') AS snap_st,
  coalesce((SELECT count(*) FROM manifest_section ms JOIN fw_chain c ON c.version_id=ms.version_id
            JOIN fw_rule r ON r.chain_id=c.chain_id WHERE ms.manifest_id=sn.manifest_id),0) AS rules,
  (SELECT count(*) FROM ingest_batch b2 WHERE b2.status='completed' AND b2.completed_at > coalesce(
      (SELECT max(b3.completed_at) FROM batch_server_summary x JOIN ingest_batch b3 USING (batch_id)
       WHERE x.server_id=s.server_id AND b3.completed_at <= $2::timestamptz), 'epoch') AND b2.completed_at <= $2::timestamptz) AS missed,
  ra.finished_at AS re_fin, (ra.reanalysis_id IS NOT NULL AND ra.finished_at IS NULL) AS re_run
FROM server s
LEFT JOIN batch_server_summary b ON b.batch_id=$1::text AND b.server_id=s.server_id
LEFT JOIN LATERAL (
  SELECT count(*) FILTER (WHERE f.severity='critical') crit, count(*) FILTER (WHERE f.severity='high') high,
         count(*) FILTER (WHERE f.severity='medium') med
  FROM batch_open_finding f WHERE f.batch_id=$1::text AND f.server_id=s.server_id AND NOT %s) fc ON true
LEFT JOIN LATERAL (
  SELECT sn.* FROM snapshot sn WHERE sn.server_id=s.server_id AND sn.collected_at <= $2::timestamptz
  ORDER BY (sn.batch_id=$1::text) DESC, sn.collected_at DESC LIMIT 1) sn ON true
LEFT JOIN LATERAL (
  SELECT * FROM host_reanalysis h WHERE h.batch_id=$1::text AND h.server_id=s.server_id ORDER BY requested_at DESC LIMIT 1) ra ON true
WHERE s.status='active' AND (b.batch_id IS NOT NULL OR EXISTS (SELECT 1 FROM batch_server_summary x JOIN ingest_batch b3 USING (batch_id)
      WHERE x.server_id=s.server_id AND b3.completed_at <= $2::timestamptz))`

// ListHosts trả danh sách host của đợt theo bộ lọc, kèm tổng số trước phân trang.
func (s *Store) ListHosts(ctx context.Context, b Batch, f HostFilter) ([]HostObj, int, error) {
	bands := s.ActiveBands(ctx)
	args := []any{b.ID, b.Completed}
	sql := fmt.Sprintf(hostSelect, ExceptionActive("f", "$2"))
	where, args := hostWhere(f, bands, args)
	hs, total, err := s.runHostQuery(ctx, sql, where, args, f, bands, b)
	if err != nil {
		return hs, total, err
	}
	ips := make([]string, len(hs))
	for i, h := range hs {
		ips[i] = h.IP
	}
	if m, err := s.ServiceLabels(ctx, ips); err == nil {
		for i := range hs {
			hs[i].Service = m[hs[i].IP]
		}
	}
	return hs, total, nil
}

// hostWhere dựng điều kiện lọc áp lên kết quả đã tính (alias cột của hostSelect theo thứ tự).
func hostWhere(f HostFilter, bands Bands, args []any) (string, []any) {
	var conds []string
	add := func(c string, v any) {
		args = append(args, v)
		conds = append(conds, strings.ReplaceAll(c, "?", fmt.Sprintf("$%d", len(args))))
	}
	if f.ServerID > 0 {
		add("server_id = ?", f.ServerID)
	}
	if f.ServerIDs != nil {
		add("server_id = ANY(?)", f.ServerIDs)
	}
	if f.Data != "" {
		add("data = ?", f.Data)
	}
	if f.Group != "" {
		add("jsonb_exists(labels, ?)", f.Group)
	}
	if f.Q != "" {
		add("(host ILIKE ? OR ip ILIKE ? OR labels::text ILIKE ?)", "%"+escapeLike(f.Q)+"%")
	}
	if f.PresentOnly {
		conds = append(conds, "present")
	}
	if f.Band != "" {
		conds = append(conds, bandCond(f.Band, bands))
	}
	if len(conds) == 0 {
		return "", args
	}
	return "WHERE " + strings.Join(conds, " AND "), args
}

// escapeLike thoát ký tự đặc biệt của LIKE.
func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// bandCond trả điều kiện SQL theo tên hạng (không nhận chuỗi người dùng: chỉ 4 giá trị cố định).
func bandCond(band string, b Bands) string {
	switch strings.ToLower(band) {
	case "critical":
		return fmt.Sprintf("score >= %d", b.Critical)
	case "high":
		return fmt.Sprintf("score >= %d AND score < %d", b.High, b.Critical)
	case "medium":
		return fmt.Sprintf("score >= %d AND score < %d", b.Medium, b.High)
	case "low":
		return fmt.Sprintf("score < %d", b.Medium)
	}
	return "false"
}

// hostRow là kết quả thô của hostSelect.
type hostRow struct {
	id, snapID             int64
	name, ip               string
	labels                 []byte
	score                  int
	present                bool
	crit, high, med        int
	collected              *time.Time
	capQuality, snapStatus string
	rules, missed          int
	reFinished             *time.Time
	reRunning              bool
}

// runHostQuery bọc hostSelect trong truy vấn ngoài có lọc, đếm tổng và phân trang.
func (s *Store) runHostQuery(ctx context.Context, inner, where string, args []any, f HostFilter, bands Bands, b Batch) ([]HostObj, int, error) {
	wrap := `WITH t0 AS (` + inner + `), t AS (SELECT server_id, name AS host, ip, labels, score, present, crit, high, med, snap_id, collected, cap_q, snap_st, rules, missed, re_fin, re_run,
		CASE WHEN NOT present THEN 'absent' WHEN cap_q='complete' AND snap_st='ok' THEN 'full' ELSE 'partial' END AS data FROM t0) `
	order := "ORDER BY host, ip"
	if f.OrderTop {
		order = "ORDER BY score DESC, host"
	}
	var total int
	if err := s.Pool.QueryRow(ctx, wrap+"SELECT count(*) FROM t "+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	q := wrap + "SELECT server_id, host, ip, labels, score, present, crit, high, med, snap_id, collected, cap_q, snap_st, rules, missed, re_fin, re_run FROM t " + where + " " + order
	if f.Limit > 0 {
		args = append(args, f.Limit, f.Offset)
		q += fmt.Sprintf(" LIMIT $%d OFFSET $%d", len(args)-1, len(args))
	}
	rows, err := s.Pool.Query(ctx, q, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []HostObj{}
	for rows.Next() {
		var r hostRow
		if err := rows.Scan(&r.id, &r.name, &r.ip, &r.labels, &r.score, &r.present, &r.crit, &r.high, &r.med, &r.snapID,
			&r.collected, &r.capQuality, &r.snapStatus, &r.rules, &r.missed, &r.reFinished, &r.reRunning); err != nil {
			return nil, 0, err
		}
		out = append(out, toHostObj(r, bands))
	}
	return out, total, rows.Err()
}

// toHostObj đổi dòng thô thành HostObj (nhãn, hạng, chuỗi snapshot_at, trạng thái dữ liệu).
func toHostObj(r hostRow, bands Bands) HostObj {
	var labels []string
	_ = json.Unmarshal(r.labels, &labels)
	if labels == nil {
		labels = []string{}
	}
	h := HostObj{Host: r.name, IP: r.ip, Score: r.score, Band: bands.Band(r.score), Critical: r.crit, High: r.high, Med: r.med,
		Rules: r.rules, Labels: labels, Data: "full", ServerID: r.id, SnapshotID: r.snapID, Reanalyzing: r.reRunning}
	if r.collected != nil {
		h.SnapshotAt = server.DisplayShort(*r.collected)
	}
	switch {
	case !r.present:
		h.Data = "absent"
		if r.missed <= 1 {
			h.SnapshotAt += " (vắng đợt này)"
		} else {
			h.SnapshotAt += fmt.Sprintf(" (vắng %d đợt)", r.missed)
		}
	case r.capQuality != "complete" || r.snapStatus != "ok":
		h.Data = "partial"
	}
	if r.reFinished != nil {
		t := r.reFinished.In(server.Saigon()).Format("15:04")
		h.ReanalyzedAt = &t
	}
	return h
}

// GetHost trả host theo tên hoặc IP trong ngữ cảnh đợt; không có → ErrNotFound.
func (s *Store) GetHost(ctx context.Context, b Batch, name string) (HostObj, error) {
	var id int64
	err := OneRow(ctx, s.Pool, `SELECT server_id FROM server WHERE (dcim_name=$1 OR host(ip)=$1) AND status='active' ORDER BY server_id LIMIT 1`,
		[]any{name}, &id)
	if err != nil {
		return HostObj{}, err
	}
	hs, _, err := s.ListHosts(ctx, b, HostFilter{ServerID: id})
	if err != nil {
		return HostObj{}, err
	}
	if len(hs) == 0 {
		return HostObj{}, ErrNotFound
	}
	return hs[0], nil
}
