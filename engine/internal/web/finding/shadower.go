package finding

import (
	"encoding/json"
	"net/http"
	"sort"

	"itablev2/engine/internal/web/server"
	"itablev2/engine/internal/web/webcore"
)

// briefFinding là finding rút gọn trong nhóm rule che.
type briefFinding struct {
	Key      string `json:"key"`
	Policy   string `json:"policy"`
	Severity string `json:"severity"`
	Subject  string `json:"subject"`
	Title    string `json:"title"`
}

// shadowGroup là nhóm finding bị cùng một rule che.
type shadowGroup struct {
	ShadowerFP string         `json:"shadower_fp"`
	Host       string         `json:"host"`
	Chain      string         `json:"chain"`
	Raw        string         `json:"raw"`
	Count      int            `json:"count"`
	Findings   []briefFinding `json:"findings"`
}

// byShadower xử lý GET /api/anomalies/by-shadower.
func (h *Handler) byShadower(w http.ResponseWriter, r *http.Request) {
	b, ok := h.Core.BatchFromRequest(w, r)
	if !ok {
		return
	}
	groups, total, err := h.groupByShadower(r, b)
	if err != nil {
		webcore.Internal(w, err)
		return
	}
	un, err := h.unreachable(r, b)
	if err != nil {
		webcore.Internal(w, err)
		return
	}
	server.WriteJSON(w, 200, map[string]any{"groups": groups, "total_groups": total, "unreachable_chains": un})
}

// Giới hạn trả về của nhóm rule che: đợt lớn có hàng chục nghìn nhóm, giao diện chỉ cần các nhóm lớn nhất.
const (
	maxShadowGroups  = 300 // số nhóm (xếp theo số finding giảm dần)
	maxGroupFindings = 20  // số finding mỗi nhóm (nặng nhất trước); Count vẫn là tổng thật
)

// shadowSQL gom finding anomaly chính, chưa có ngoại lệ, theo (host, rule che) ngay trong SQL (D-280).
// Rule che (chain, raw) lấy từ evidence role primary_cover nên không phải tra lại fw_rule cho từng nhóm.
const shadowSQL = `WITH a AS (
  SELECT bof.server_id, coalesce(nullif(s.dcim_name,''), host(s.ip)) AS host, f.finding_key, f.policy_code,
         coalesce(f.severity,'') AS severity, coalesce(f.message,'') AS message, f.subject,
         jsonb_path_query_first(f.evidence, '$[*] ? (@.role == "primary_cover")') AS cov
  FROM batch_open_finding bof
  JOIN finding f ON f.run_id=bof.last_run_id AND f.finding_key=bof.finding_key
  JOIN server s ON s.server_id=bof.server_id
  JOIN policy_def d ON d.policy_code=f.policy_code AND d."group"='anomaly'
  LEFT JOIN (SELECT DISTINCT server_id, finding_key FROM finding_exception
             WHERE revoked_at IS NULL AND expires_at >= ($2::timestamptz)::date) ex
         ON ex.server_id=bof.server_id AND ex.finding_key=bof.finding_key
  WHERE bof.batch_id=$1::text AND f."primary" IS NOT FALSE AND ex.server_id IS NULL
), g AS (
  SELECT host, cov->'rule'->>'fingerprint' AS fp, min(cov->'rule'->>'table')||':'||min(cov->'rule'->>'chain') AS chain,
         min(cov->'rule'->>'raw') AS raw, count(*) AS n,
         (array_agg(jsonb_build_object('key',finding_key,'policy',policy_code,'severity',severity,'subject',subject,'title',message)
            ORDER BY CASE lower(severity) WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, finding_key))[1:$3] AS fs
  FROM a WHERE cov->'rule'->>'fingerprint' IS NOT NULL GROUP BY host, cov->'rule'->>'fingerprint'
)
SELECT host, fp, coalesce(chain,''), coalesce(raw,''), n, to_jsonb(fs), count(*) OVER () FROM g ORDER BY n DESC, host, fp LIMIT $4`

// groupByShadower trả tối đa maxShadowGroups nhóm finding anomaly theo (host, rule che) và tổng số nhóm.
func (h *Handler) groupByShadower(r *http.Request, b webcore.Batch) ([]shadowGroup, int, error) {
	rows, err := h.Core.Pool.Query(r.Context(), shadowSQL, b.ID, b.Completed, maxGroupFindings, maxShadowGroups)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out, total := []shadowGroup{}, 0
	for rows.Next() {
		var g shadowGroup
		var raw []byte
		if err := rows.Scan(&g.Host, &g.ShadowerFP, &g.Chain, &g.Raw, &g.Count, &raw, &total); err != nil {
			return nil, 0, err
		}
		var fs []struct {
			Key, Policy, Severity, Title string
			Subject                      map[string]any
		}
		if err := json.Unmarshal(raw, &fs); err != nil {
			return nil, 0, err
		}
		g.Findings = make([]briefFinding, 0, len(fs))
		for _, f := range fs {
			g.Findings = append(g.Findings, briefFinding{Key: f.Key, Policy: f.Policy, Severity: webcore.Title(f.Severity), Subject: webcore.SubjectText(f.Subject), Title: f.Title})
		}
		out = append(out, g)
	}
	return out, total, rows.Err()
}

// unreachableChain là chain không hook nào nhảy tới.
type unreachableChain struct {
	Host       string `json:"host"`
	TableChain string `json:"table_chain"`
	RulesCount int    `json:"rules_count"`
	Note       string `json:"note"`
}

// unreachable tìm chain tự tạo không với tới được từ base chain qua jump (BFS theo từng snapshot của đợt).
func (h *Handler) unreachable(r *http.Request, b webcore.Batch) ([]unreachableChain, error) {
	rows, err := h.Core.Pool.Query(r.Context(), `SELECT sn.snapshot_id, coalesce(nullif(s.dcim_name,''), host(s.ip)), c.family, c.table_name, c.chain_name,
		coalesce(c.builtin,false), (SELECT count(*) FROM fw_rule x WHERE x.chain_id=c.chain_id),
		coalesce((SELECT array_agg(DISTINCT x.verdict_target) FROM fw_rule x WHERE x.chain_id=c.chain_id AND x.verdict_kind='jump' AND x.verdict_target IS NOT NULL),'{}')
		FROM snapshot sn JOIN server s USING (server_id) JOIN manifest_section ms ON ms.manifest_id=sn.manifest_id
		JOIN fw_chain c ON c.version_id=ms.version_id WHERE sn.batch_id=$1 AND s.status='active'
		ORDER BY sn.snapshot_id, c.family, c.table_name, c.chain_name`, b.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type chain struct {
		host, key, label string
		builtin          bool
		n                int
		jumps            []string
	}
	bySnap := map[int64][]chain{}
	for rows.Next() {
		var sid int64
		var c chain
		var fam, tbl, name string
		if err := rows.Scan(&sid, &c.host, &fam, &tbl, &name, &c.builtin, &c.n, &c.jumps); err != nil {
			return nil, err
		}
		c.key, c.label = fam+"|"+tbl+"|"+name, tbl+":"+name
		for i, j := range c.jumps {
			c.jumps[i] = fam + "|" + tbl + "|" + j
		}
		bySnap[sid] = append(bySnap[sid], c)
	}
	out := []unreachableChain{}
	for _, chains := range bySnap {
		seen := map[string]bool{}
		var queue []string
		byKey := map[string]chain{}
		for _, c := range chains {
			byKey[c.key] = c
			if c.builtin {
				seen[c.key] = true
				queue = append(queue, c.key)
			}
		}
		for len(queue) > 0 {
			cur := queue[0]
			queue = queue[1:]
			for _, j := range byKey[cur].jumps {
				if !seen[j] {
					seen[j] = true
					queue = append(queue, j)
				}
			}
		}
		for _, c := range chains {
			if !seen[c.key] {
				out = append(out, unreachableChain{Host: c.host, TableChain: c.label, RulesCount: c.n, Note: "Không có base chain nào nhảy tới chain này."})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host+out[i].TableChain < out[j].Host+out[j].TableChain })
	return out, nil
}
