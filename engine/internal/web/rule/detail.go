package rule

import (
	"context"
	"net/http"

	"itablev2/engine/internal/web/assets"
	"itablev2/engine/internal/web/host"
	"itablev2/engine/internal/web/webcore"
)

// disabledRule là rule bị rule này làm vô hiệu (che).
type disabledRule struct {
	FP         string `json:"fp"`
	FindingKey string `json:"finding_key"`
	Policy     string `json:"policy"`
	Severity   string `json:"severity"`
	Chain      string `json:"chain"`
	Raw        string `json:"raw"`
	Title      string `json:"title"`
}

// buildDetail dựng chi tiết rule theo fingerprint của host trong đợt.
func buildDetail(r *http.Request, core *webcore.Store, b webcore.Batch, ho webcore.HostObj, fp string) (map[string]any, error) {
	ctx := r.Context()
	snaps, err := host.Snapshots(ctx, core, ho.ServerID)
	if err != nil {
		return nil, err
	}
	si, ok := host.ForBatch(snaps, b)
	if !ok {
		return nil, webcore.ErrNotFound
	}
	rules, err := core.SnapshotRules(ctx, ho.Host, ho.ServerID, si.SnapshotID, si.CollectedAt)
	if err != nil {
		return nil, err
	}
	var rule *webcore.RuleObj
	for _, x := range rules {
		if x.FP == fp && (rule == nil || x.Occurrence < rule.Occurrence) {
			rule = x
		}
	}
	if rule == nil {
		return nil, webcore.ErrNotFound
	}
	fs, _, err := core.ListFindings(ctx, b, webcore.FindingFilter{ServerID: ho.ServerID, RuleFP: fp, ShowWhitelisted: true})
	if err != nil {
		return nil, err
	}
	dis, err := disabledFor(ctx, core, b, ho, rules, fp)
	if err != nil {
		return nil, err
	}
	hist, err := ruleHistory(ctx, core, b, ho, fp)
	if err != nil {
		return nil, err
	}
	out := ruleMap(rule)
	out["title"] = rule.Table + ":" + rule.Chain + "#" + itoa(rule.Pos)
	out["snapshot"] = si.ID
	out["findings"] = fs
	out["disables_rules"] = dis
	out["counters"] = map[string]int64{"packets": rule.Packets, "bytes": rule.Bytes}
	out["history"] = hist
	svc, err := ruleServices(ctx, core, ho, rule)
	if err != nil {
		return nil, err
	}
	out["services"] = svc
	return out, nil
}

// ruleServices tra danh bạ asset_service cho IP nguồn, đích của rule và IP của host; chỉ có dòng khi IP/dải có service.
func ruleServices(ctx context.Context, core *webcore.Store, ho webcore.HostObj, r *webcore.RuleObj) (map[string][]assets.Asset, error) {
	out := map[string][]assets.Asset{}
	for k, t := range map[string]string{"src": r.Src, "dst": r.Dst, "host": ho.IP} {
		rows, err := assets.Lookup(ctx, core.Pool, t)
		if err != nil {
			return nil, err
		}
		out[k] = rows
	}
	return out, nil
}

// itoa đổi số nguyên sang chuỗi.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

// ruleMap đổi RuleObj thành map JSON (không kèm group).
func ruleMap(r *webcore.RuleObj) map[string]any {
	return map[string]any{"fp": r.FP, "host": r.Host, "table": r.Table, "chain": r.Chain, "pos": r.Pos, "raw": r.Raw,
		"understood": r.Understood, "action": r.Action, "severity": r.Severity, "policy": r.Policy, "packets": r.Packets,
		"bytes": r.Bytes, "ports": r.Ports, "src": r.Src, "dst": r.Dst, "proto": r.Proto, "origin": r.Origin,
		"disables_count": r.DisablesCount, "shadowed_by": r.ShadowedBy, "jump_path": r.JumpPath}
}

// disabledFor liệt kê rule bị rule fp che: các finding có rule che chính trỏ tới fp.
func disabledFor(ctx context.Context, core *webcore.Store, b webcore.Batch, ho webcore.HostObj, rules []*webcore.RuleObj, fp string) ([]disabledRule, error) {
	fs, _, err := core.ListFindings(ctx, b, webcore.FindingFilter{ServerID: ho.ServerID, ShowWhitelisted: true})
	if err != nil {
		return nil, err
	}
	byFP := map[string]*webcore.RuleObj{}
	for _, r := range rules {
		byFP[r.FP] = r
	}
	out := []disabledRule{}
	for _, f := range fs {
		if f.ShadowerFP != fp || f.RuleFP == "" {
			continue
		}
		d := disabledRule{FP: f.RuleFP, FindingKey: f.Key, Policy: f.Policy, Severity: f.Severity, Title: f.Subject}
		if r := byFP[f.RuleFP]; r != nil {
			d.Chain, d.Raw = r.Chain, r.Raw
		}
		out = append(out, d)
	}
	return out, nil
}

// ruleHistory trả 8 ô open/closed: rule có finding mở trong từng đợt trong 8 đợt gần nhất (cũ → mới).
func ruleHistory(ctx context.Context, core *webcore.Store, b webcore.Batch, ho webcore.HostObj, fp string) ([]string, error) {
	rows, err := core.Pool.Query(ctx, `SELECT EXISTS (SELECT 1 FROM batch_open_finding bof JOIN finding f
		ON f.run_id=bof.last_run_id AND f.finding_key=bof.finding_key WHERE bof.batch_id=x.batch_id AND bof.server_id=$1
		AND f.subject->'rule'->>'fingerprint'=$2)
		FROM (SELECT batch_id, completed_at FROM ingest_batch WHERE status='completed' AND completed_at <= $3
		      ORDER BY completed_at DESC LIMIT 8) x ORDER BY x.completed_at`, ho.ServerID, fp, b.Completed)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var open bool
		if err := rows.Scan(&open); err != nil {
			return nil, err
		}
		got = append(got, map[bool]string{true: "open", false: "closed"}[open])
	}
	out := make([]string, 8)
	for i := range out {
		out[i] = "closed"
	}
	copy(out[8-len(got):], got)
	return out, rows.Err()
}
