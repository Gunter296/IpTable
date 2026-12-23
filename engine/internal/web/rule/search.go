package rule

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"itablev2/engine/internal/web/query"
	"itablev2/engine/internal/web/server"
	"itablev2/engine/internal/web/webcore"
)

// SearchItem là một dòng kết quả Tìm rule.
type SearchItem struct {
	Host        string  `json:"host"`
	TableChain  string  `json:"table_chain"`
	Raw         string  `json:"raw"`
	Action      string  `json:"action"`
	Severity    *string `json:"severity"`
	Policy      *string `json:"policy"`
	Packets     int64   `json:"packets"`
	Fingerprint string  `json:"fingerprint"`
	Service     string  `json:"service,omitempty"` // nhãn service của IP host theo danh bạ; trống nếu không có

	ip string // IP host, chỉ dùng để tra danh bạ
}

// ChartPoint là số rule khớp ở một đợt.
type ChartPoint struct {
	Batch string `json:"batch"`
	Count int    `json:"count"`
}

// SearchResult là phản hồi Tìm rule.
type SearchResult struct {
	Items    []SearchItem `json:"items"`
	Total    int          `json:"total"`
	Page     int          `json:"page"`
	PageSize int          `json:"page_size"`
	Chart    []ChartPoint `json:"chart"`
}

// baseFrom là phần FROM dùng chung: snapshot của đợt ($1 batch_id) → rule → finding cao nhất trên rule.
const baseFrom = `
FROM (SELECT DISTINCT ON (sn.server_id) sn.server_id, sn.snapshot_id, sn.manifest_id, sn.collected_at
      FROM snapshot sn WHERE sn.batch_id=$1::text ORDER BY sn.server_id, sn.collected_at DESC) cur
JOIN server s ON s.server_id=cur.server_id AND s.status='active'
JOIN manifest_section ms ON ms.manifest_id=cur.manifest_id
JOIN fw_chain c ON c.version_id=ms.version_id
JOIN fw_rule r ON r.chain_id=c.chain_id` + fxJoin

// baseCore là baseFrom không có finding (fx): dùng khi điều kiện không lọc theo severity/policy (D-280),
// vì tra finding cho từng rule khớp tốn ~0,07 ms/rule (73k rule khớp ≈ 5 giây).
const baseCore = `
FROM (SELECT DISTINCT ON (sn.server_id) sn.server_id, sn.snapshot_id, sn.manifest_id, sn.collected_at
      FROM snapshot sn WHERE sn.batch_id=$1::text ORDER BY sn.server_id, sn.collected_at DESC) cur
JOIN server s ON s.server_id=cur.server_id AND s.status='active'
JOIN manifest_section ms ON ms.manifest_id=cur.manifest_id
JOIN fw_chain c ON c.version_id=ms.version_id
JOIN fw_rule r ON r.chain_id=c.chain_id`

// fxJoin gắn finding nặng nhất của rule.
const fxJoin = `
LEFT JOIN LATERAL (
  SELECT f.severity, f.policy_code FROM finding f
  WHERE f.run_id=(SELECT coalesce(reused_from_run_id, run_id) FROM engine_run WHERE snapshot_id=cur.snapshot_id ORDER BY ran_at DESC, run_id DESC LIMIT 1)
    AND f.subject->'rule'->>'fingerprint'=r.fingerprint AND (f.subject->'rule'->>'occurrence')::int=r.occurrence
  ORDER BY CASE lower(f.severity) WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END DESC LIMIT 1) fx ON true`

// fxAgg gắn finding nặng nhất của rule bằng một bảng gộp sẵn theo (snapshot, fingerprint, occurrence) và hash join,
// dùng khi lọc theo severity/policy trên toàn đợt (lateral từng rule quá chậm ở hàng trăm nghìn rule).
const fxAgg = `
LEFT JOIN (
  SELECT run.snapshot_id, f.subject->'rule'->>'fingerprint' AS fp, (f.subject->'rule'->>'occurrence')::int AS occ,
         (array_agg(f.severity ORDER BY CASE lower(f.severity) WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END DESC))[1] AS severity,
         (array_agg(f.policy_code ORDER BY CASE lower(f.severity) WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3 WHEN 'low' THEN 2 ELSE 1 END DESC))[1] AS policy_code
  FROM (SELECT DISTINCT ON (er.snapshot_id) er.snapshot_id, coalesce(er.reused_from_run_id, er.run_id) AS rid
        FROM engine_run er JOIN snapshot sn ON sn.snapshot_id=er.snapshot_id WHERE sn.batch_id=$1::text
        ORDER BY er.snapshot_id, er.ran_at DESC, er.run_id DESC) run
  JOIN finding f ON f.run_id=run.rid WHERE f.subject->'rule' IS NOT NULL GROUP BY 1, 2, 3
) fx ON fx.snapshot_id=cur.snapshot_id AND fx.fp=r.fingerprint::text AND fx.occ=r.occurrence`

// fromFor chọn phần FROM cho đếm/chọn trang: chỉ gắn finding (bản gộp) khi điều kiện cần cột fx.
func fromFor(where string) string {
	if strings.Contains(where, "fx.") {
		return baseCore + fxAgg
	}
	return baseCore
}

// searchRules chạy truy vấn đã parse cho đợt b: trang kết quả + biểu đồ ≤8 đợt gần nhất.
func searchRules(ctx context.Context, core *webcore.Store, b webcore.Batch, e query.Expr, pg server.Page) (*SearchResult, error) {
	where, args := query.ToSQL(e, query.RuleColumns, 1)
	res := &SearchResult{Items: []SearchItem{}, Page: pg.Page, PageSize: pg.Size}
	err := core.ReadTx(ctx, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, "SELECT count(*) "+fromFor(where)+" WHERE "+where, append([]any{b.ID}, args...)...).Scan(&res.Total); err != nil {
			return err
		}
		if err := pageQuery(ctx, tx, b, where, args, pg, res); err != nil {
			return err
		}
		return chartQuery(ctx, tx, b, where, args, res)
	})
	if err == nil {
		fillServices(ctx, core, res.Items)
	}
	return res, err
}

// pageQuery lấy một trang kết quả.
func pageQuery(ctx context.Context, tx pgx.Tx, b webcore.Batch, where string, args []any, pg server.Page, res *SearchResult) error {
	n := len(args) + 1
	sql := fmt.Sprintf(`SELECT coalesce(nullif(s.dcim_name,''), host(s.ip)), c.table_name||':'||c.chain_name, coalesce(r.raw,''),
		upper(coalesce(r.verdict_kind,'')), initcap(fx.severity), fx.policy_code, coalesce((SELECT a.last_pkts FROM fw_rule_activity a
		WHERE a.server_id=cur.server_id AND a.rule_key=c.family||'|'||c.table_name||'|'||c.chain_name||'|'||r.fingerprint||'|'||r.occurrence
		AND a.valid_from <= cur.collected_at AND (a.valid_to IS NULL OR a.valid_to > cur.collected_at) LIMIT 1),0), coalesce(r.fingerprint,''), host(s.ip)
		%s WHERE (cur.snapshot_id, r.rule_id) IN (SELECT snapshot_id, rule_id FROM pg) ORDER BY 1, c.table_name, c.chain_name, r.position`, baseFrom)
	// Chọn trang trước (không tra finding), rồi mới gắn finding/packets cho đúng các rule của trang.
	sql = fmt.Sprintf(`WITH pg AS MATERIALIZED (SELECT cur.snapshot_id, r.rule_id %s WHERE %s
		ORDER BY coalesce(nullif(s.dcim_name,''), host(s.ip)), c.table_name, c.chain_name, r.position LIMIT $%d OFFSET $%d) `,
		fromFor(where), where, n+1, n+2) + sql
	rows, err := tx.Query(ctx, sql, append(append([]any{b.ID}, args...), pg.Size, pg.Offset())...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var it SearchItem
		if err := rows.Scan(&it.Host, &it.TableChain, &it.Raw, &it.Action, &it.Severity, &it.Policy, &it.Packets, &it.Fingerprint, &it.ip); err != nil {
			return err
		}
		res.Items = append(res.Items, it)
	}
	return rows.Err()
}

// chartQuery đếm số rule khớp ở ≤8 đợt gần nhất (cũ → mới).
func chartQuery(ctx context.Context, tx pgx.Tx, b webcore.Batch, where string, args []any, res *SearchResult) error {
	rows, err := tx.Query(ctx, `SELECT batch_id, completed_at FROM ingest_batch WHERE status='completed' AND completed_at <= $1
		ORDER BY completed_at DESC LIMIT 8`, b.Completed)
	if err != nil {
		return err
	}
	type bt struct {
		id string
		at time.Time
	}
	var bs []bt
	for rows.Next() {
		var x bt
		if err := rows.Scan(&x.id, &x.at); err != nil {
			rows.Close()
			return err
		}
		bs = append(bs, x)
	}
	rows.Close()
	for i := len(bs) - 1; i >= 0; i-- {
		var n int
		if err := tx.QueryRow(ctx, "SELECT count(*) "+fromFor(where)+" WHERE "+where, append([]any{bs[i].id}, args...)...).Scan(&n); err != nil {
			return err
		}
		res.Chart = append(res.Chart, ChartPoint{Batch: bs[i].at.In(server.Saigon()).Format("02/01"), Count: n})
	}
	return nil
}

// fillServices gắn nhãn service (theo IP host) vào kết quả; lỗi tra danh bạ thì bỏ qua.
func fillServices(ctx context.Context, core *webcore.Store, items []SearchItem) {
	ips := make([]string, len(items))
	for i, it := range items {
		ips[i] = it.ip
	}
	m, err := core.ServiceLabels(ctx, ips)
	if err != nil {
		return
	}
	for i := range items {
		items[i].Service = m[items[i].ip]
	}
}
