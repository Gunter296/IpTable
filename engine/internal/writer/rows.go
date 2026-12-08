package writer

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/jackc/pgx/v5"

	"itablev2/engine/internal/model"
)

// insertFindings chèn mọi finding bằng một câu INSERT … jsonb_to_recordset (nguyên tử cùng transaction).
func insertFindings(ctx context.Context, tx pgx.Tx, runID int64, fs []model.Finding) error {
	if len(fs) == 0 {
		return nil
	}
	b, err := json.Marshal(fs)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO finding(run_id, finding_key, policy_code, severity, confidence, subject, message, evidence,
		"primary", primary_key)
		SELECT $1, f.finding_key, f.policy_code, f.severity, f.confidence, f.subject, f.message, COALESCE(f.evidence, '[]'::jsonb),
		f."primary", f.primary_key
		FROM jsonb_to_recordset($2::jsonb) AS f(finding_key text, policy_code text, severity text, confidence text,
		subject jsonb, message text, evidence jsonb, "primary" boolean, primary_key text)`, runID, string(b))
	if err != nil {
		return fmt.Errorf("ghi finding: %w", err)
	}
	return nil
}

// cidrArray là biểu thức SQL đổi cột jsonb (mảng chuỗi CIDR) thành cidr[]; NULL nếu không phải mảng.
func cidrArray(col string) string {
	return fmt.Sprintf(`CASE WHEN jsonb_typeof(e.%[1]s) = 'array' THEN COALESCE((SELECT array_agg(network(x::inet))
		FROM jsonb_array_elements_text(e.%[1]s) x), '{}'::cidr[]) END`, col)
}

// insertEdges chèn mọi cạnh; dport [[lo,hi]] -> int4multirange, src/dst -> cidr[].
func insertEdges(ctx context.Context, tx pgx.Tx, runID int64, es []model.Edge) error {
	if len(es) == 0 {
		return nil
	}
	b, err := json.Marshal(es)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO edge(run_id, edge_key, kind, family, src, src_neg, in_if, dst, proto, dport, publish_target,
		effectiveness, blocked_by, rule, path, origin_tag)
		SELECT $1, e.edge_key, e.kind, e.family, `+cidrArray("src")+`, e.src_neg, e.in_if, `+cidrArray("dst")+`, e.proto,
		CASE WHEN jsonb_typeof(e.dport) = 'array' THEN COALESCE((SELECT range_agg(int4range((p->>0)::int, (p->>1)::int, '[]'))
		FROM jsonb_array_elements(e.dport) p), '{}'::int4multirange) END,
		CASE WHEN jsonb_typeof(e.publish_target) = 'object' THEN e.publish_target END,
		e.effectiveness, e.blocked_by, e.rule, e.path, e.origin_tag
		FROM jsonb_to_recordset($2::jsonb) AS e(edge_key text, kind text, family text, src jsonb, src_neg boolean, in_if text,
		dst jsonb, proto text, dport jsonb, publish_target jsonb, effectiveness text, blocked_by jsonb, rule jsonb, path jsonb,
		origin_tag text)`, runID, string(b))
	if err != nil {
		return fmt.Errorf("ghi edge: %w", err)
	}
	return nil
}
