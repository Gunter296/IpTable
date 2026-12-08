package webcore

import (
	"context"
	"encoding/json"
	"strings"
)

// FindingRow là một finding của run (đọc thô từ bảng finding).
type FindingRow struct {
	Key, Policy, Severity, Confidence, Message string
	Primary                                    bool
	PrimaryKey                                 string
	Subject                                    map[string]any
	Evidence                                   []map[string]any
	Group                                      string
}

// SeverityRank cho phép so sánh độ nặng (cao hơn = nặng hơn).
var SeverityRank = map[string]int{"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}

// Title viết hoa chữ đầu (critical → Critical).
func Title(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// RunFor trả run_id mang finding của snapshot (theo run mới nhất, đi theo reused_from_run_id); 0 nếu chưa có.
func (s *Store) RunFor(ctx context.Context, snapshotID int64) (int64, error) {
	var id int64
	err := s.Pool.QueryRow(ctx, `SELECT coalesce(reused_from_run_id, run_id) FROM engine_run
		WHERE snapshot_id=$1 ORDER BY ran_at DESC, run_id DESC LIMIT 1`, snapshotID).Scan(&id)
	if err != nil {
		return 0, nil
	}
	return id, nil
}

// RunFindings đọc mọi finding của run kèm nhóm policy.
func (s *Store) RunFindings(ctx context.Context, runID int64) ([]FindingRow, error) {
	rows, err := s.Pool.Query(ctx, `SELECT f.finding_key, f.policy_code, coalesce(f.severity,''), coalesce(f.confidence,''),
		coalesce(f.message,''), coalesce(f."primary",true), coalesce(f.primary_key,''), coalesce(f.subject,'{}'::jsonb),
		coalesce(f.evidence,'[]'::jsonb), coalesce(d."group",'')
		FROM finding f LEFT JOIN policy_def d USING (policy_code) WHERE f.run_id=$1 ORDER BY f.finding_key`, runID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []FindingRow
	for rows.Next() {
		var f FindingRow
		var subj, ev []byte
		if err := rows.Scan(&f.Key, &f.Policy, &f.Severity, &f.Confidence, &f.Message, &f.Primary, &f.PrimaryKey, &subj, &ev, &f.Group); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(subj, &f.Subject)
		_ = json.Unmarshal(ev, &f.Evidence)
		out = append(out, f)
	}
	return out, rows.Err()
}

// SubjectRule trả (fingerprint, occurrence) của rule trong subject; ok=false nếu không phải finding rule.
func (f FindingRow) SubjectRule() (fp string, occ int, ok bool) {
	r, _ := f.Subject["rule"].(map[string]any)
	if r == nil {
		return "", 0, false
	}
	fp, _ = r["fingerprint"].(string)
	if n, isNum := r["occurrence"].(float64); isNum {
		occ = int(n)
	}
	return fp, occ, fp != ""
}

// CoverRules trả fingerprint các rule che (evidence role primary_cover/shadowed_by/duplicate_of...).
func (f FindingRow) CoverRules() []map[string]any {
	var out []map[string]any
	for _, e := range f.Evidence {
		role, _ := e["role"].(string)
		if role == "primary_cover" || role == "shadowed_by" || role == "duplicate_of" || role == "redundant_by" {
			if r, ok := e["rule"].(map[string]any); ok {
				out = append(out, r)
			}
		}
	}
	return out
}
