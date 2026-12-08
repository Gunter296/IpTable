package finding

import (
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
	fs, _, err := h.Core.ListFindings(r.Context(), b, webcore.FindingFilter{Group: "anomaly"})
	if err != nil {
		webcore.Internal(w, err)
		return
	}
	groups, err := h.groupByShadower(r, b, fs)
	if err != nil {
		webcore.Internal(w, err)
		return
	}
	un, err := h.unreachable(r, b)
	if err != nil {
		webcore.Internal(w, err)
		return
	}
	server.WriteJSON(w, 200, map[string]any{"groups": groups, "unreachable_chains": un})
}

// groupByShadower gom finding anomaly có rule che theo (host, shadower_fp), lấy chain/raw của rule che từ snapshot.
func (h *Handler) groupByShadower(r *http.Request, b webcore.Batch, fs []webcore.FindingObj) ([]shadowGroup, error) {
	idx := map[string]*shadowGroup{}
	var order []string
	for _, f := range fs {
		if f.ShadowerFP == "" {
			continue
		}
		k := f.Host + "|" + f.ShadowerFP
		g := idx[k]
		if g == nil {
			g = &shadowGroup{ShadowerFP: f.ShadowerFP, Host: f.Host, Findings: []briefFinding{}}
			idx[k] = g
			order = append(order, k)
			chain, raw, err := h.coverRule(r, b, f.ServerID, f.ShadowerFP)
			if err != nil {
				return nil, err
			}
			g.Chain, g.Raw = chain, raw
		}
		g.Count++
		g.Findings = append(g.Findings, briefFinding{Key: f.Key, Policy: f.Policy, Severity: f.Severity, Subject: f.Subject, Title: f.Title})
	}
	out := make([]shadowGroup, 0, len(order))
	for _, k := range order {
		out = append(out, *idx[k])
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Count > out[j].Count })
	return out, nil
}

// coverRule tra chain và raw của rule che theo fingerprint trong snapshot của host ở đợt b.
func (h *Handler) coverRule(r *http.Request, b webcore.Batch, serverID int64, fp string) (string, string, error) {
	var chain, raw string
	err := h.Core.Pool.QueryRow(r.Context(), `SELECT c.table_name||':'||c.chain_name, coalesce(ru.raw,'')
		FROM snapshot sn JOIN manifest_section ms ON ms.manifest_id=sn.manifest_id JOIN fw_chain c ON c.version_id=ms.version_id
		JOIN fw_rule ru ON ru.chain_id=c.chain_id WHERE sn.server_id=$1 AND sn.batch_id=$2 AND ru.fingerprint=$3 LIMIT 1`,
		serverID, b.ID, fp).Scan(&chain, &raw)
	if err != nil {
		return "", "", nil
	}
	return chain, raw, nil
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
