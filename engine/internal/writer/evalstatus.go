package writer

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/jackc/pgx/v5"

	"itablev2/engine/internal/model"
)

// evalPriority là thứ tự ưu tiên eval_status: duplicate > shadowed > redundant (D-016).
var evalPriority = []struct{ policy, status string }{
	{"DUPLICATE", "duplicate"}, {"SHADOWED", "shadowed"}, {"REDUNDANT", "redundant"},
}

// evalRow là một rule cần ghi eval_status.
type evalRow struct {
	Family      string         `json:"family"`
	Table       string         `json:"table_name"`
	Chain       string         `json:"chain"`
	Fingerprint string         `json:"fingerprint"`
	Occurrence  int            `json:"occurrence"`
	Status      string         `json:"status"`
	Detail      map[string]any `json:"detail"`
}

// updateEvalStatus xoá rồi ghi lại fw_rule.eval_status/eval_detail của ruleset version (chỉ gọi khi config active).
func updateEvalStatus(ctx context.Context, tx pgx.Tx, snap SnapshotRef, fs []model.Finding) error {
	if snap.RulesetVersionID == nil {
		return nil
	}
	if _, err := tx.Exec(ctx, "UPDATE fw_rule SET eval_status = NULL, eval_detail = NULL WHERE version_id = $1", *snap.RulesetVersionID); err != nil {
		return fmt.Errorf("xoá eval_status: %w", err)
	}
	rows := evalRows(fs)
	if len(rows) == 0 {
		return nil
	}
	b, err := json.Marshal(rows)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE fw_rule r SET eval_status = x.status, eval_detail = x.detail
		FROM fw_chain c, jsonb_to_recordset($2::jsonb) AS x(family text, table_name text, chain text, fingerprint text,
		occurrence int, status text, detail jsonb)
		WHERE r.version_id = $1 AND c.chain_id = r.chain_id AND c.family = x.family AND c.table_name = x.table_name
		AND c.chain_name = x.chain AND r.fingerprint::text = x.fingerprint AND r.occurrence = x.occurrence`, *snap.RulesetVersionID, string(b))
	if err != nil {
		return fmt.Errorf("ghi eval_status: %w", err)
	}
	return nil
}

// evalRows chọn, cho mỗi rule, finding có policy ưu tiên cao nhất.
func evalRows(fs []model.Finding) []evalRow {
	best := map[string]evalRow{}
	rank := map[string]int{}
	for _, f := range fs {
		if f.Subject.Rule == nil {
			continue
		}
		for i, p := range evalPriority {
			r := f.Subject.Rule
			key := fmt.Sprintf("%s|%s|%s|%s|%d", r.Family, r.Table, r.Chain, r.Fingerprint, r.Occurrence)
			if p.policy != f.PolicyCode {
				continue
			}
			if old, ok := rank[key]; ok && old <= i {
				continue
			}
			rank[key] = i
			best[key] = evalRow{r.Family, r.Table, r.Chain, r.Fingerprint, r.Occurrence, p.status,
				map[string]any{"policy": f.PolicyCode, "finding_key": f.FindingKey}}
		}
	}
	out := make([]evalRow, 0, len(best))
	for _, v := range best {
		out = append(out, v)
	}
	return out
}
