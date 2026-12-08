package writer_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"itablev2/engine/internal/configrepo"
	"itablev2/engine/internal/db/testdb"
	"itablev2/engine/internal/model"
	"itablev2/engine/internal/policyconfig"
	"itablev2/engine/internal/runstore"
	"itablev2/engine/internal/writer"
)

// env là dữ liệu nền cho test writer.
type env struct {
	pool *pgxpool.Pool
	snap writer.SnapshotRef
	fp   string
}

// setup tạo server, snapshot, một ruleset version có một rule (eval_status ban đầu NULL) và hai phiên bản config.
func setup(t *testing.T) env {
	pool := testdb.New(t)
	ctx := context.Background()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`INSERT INTO server(server_id, ip) VALUES (1, '10.0.0.1')`)
	exec(`INSERT INTO snapshot(snapshot_id, server_id, collected_at, status) VALUES (1, 1, now(), 'ok')`)
	exec(`INSERT INTO section_version(version_id, server_id, section_code, content_hash, parser_version) VALUES (5, 1, 'IPTABLES_SAVE', 'h', 'p')`)
	exec(`INSERT INTO fw_chain(chain_id, version_id, source_origin, family, table_name, chain_name) VALUES (7, 5, 'runtime', 'ip', 'filter', 'INPUT')`)
	exec(`INSERT INTO fw_rule(chain_id, version_id, position, fingerprint, occurrence) VALUES (7, 5, 1, 'ffffffffffffffff', 2)`)
	exec(`INSERT INTO risk_config_version(config_version_id, version, status, content, content_sha256) VALUES
		(1, 1, 'archived', '{"version":"1.0"}', 'a'), (2, 2, 'active', '{"version":"1.0"}', 'a')`)
	v := int64(5)
	return env{pool: pool, snap: writer.SnapshotRef{ServerID: 1, SnapshotID: 1, RulesetVersionID: &v,
		SectionStatus: map[string]string{"ROUTES": "truncated", "SYSCTL": "ok"}}, fp: "ffffffffffffffff"}
}

// cfg dựng ConfigRef với id/status cho trước.
func cfg(t *testing.T, id int64, status string) configrepo.ConfigRef {
	c, err := policyconfig.Validate([]byte(`{"version":"1.0"}`), "../../../schemas/policy-config.v1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	return configrepo.ConfigRef{ID: id, Version: int(id), Status: status, Config: c}
}

// result dựng EngineResult có một finding chính, một finding phụ, một cạnh, một finding DUPLICATE trên rule.
func result(fp string) model.EngineResult {
	ruleRef := model.RuleRef{Family: "ip", Table: "filter", Chain: "INPUT", Fingerprint: fp, Occurrence: 2, Position: 1, Raw: "-A INPUT"}
	pk := "k1"
	return model.EngineResult{InputHash: "H1", EngineVersion: "0.1.0",
		Skipped: []model.Skipped{{PolicyCode: "PUB-MGMT", Reason: "required_section_unavailable",
			MissingSections: []model.MissingSection{{Code: "ROUTES", Status: "truncated"}}}},
		Findings: []model.Finding{
			{FindingKey: "k1", PolicyCode: "PUB-WIDE", Severity: "high", Confidence: "full", Primary: true,
				Subject: model.Subject{Scope: "rule", Rule: &ruleRef}, Message: "m1", Evidence: []model.Evidence{}},
			{FindingKey: "k2", PolicyCode: "DUPLICATE", Severity: "low", Confidence: "full", Primary: false, PrimaryKey: &pk,
				Subject: model.Subject{Scope: "rule", Rule: &ruleRef}, Message: "m2", Evidence: []model.Evidence{}},
		},
		Edges: []model.Edge{{EdgeKey: "e1", Kind: "input", Family: "ip", Src: []string{"10.0.0.0/8"}, Dst: nil,
			Proto: strp("tcp"), Dport: [][2]int{{22, 22}, {80, 81}}, Effectiveness: "effective", BlockedBy: []model.BlockedBy{},
			Rule: ruleRef, Path: []model.PathStep{{Chain: "INPUT", Position: 1}}, OriginTag: "user"}}}
}

func strp(s string) *string { return &s }

func count(t *testing.T, pool *pgxpool.Pool, sql string, args ...any) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(), sql, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestWriteAtomic: COPY/ghi cạnh lỗi (kind sai CHECK) -> không còn dòng engine_run/finding nào (Review Focus 3).
func TestWriteAtomic(t *testing.T) {
	e := setup(t)
	res := result(e.fp)
	res.Edges[0].Kind = "bogus"
	if _, err := writer.Write(context.Background(), e.pool, e.snap, res, []string{"PUB-WIDE"}, cfg(t, 2, "active")); err == nil {
		t.Fatal("kỳ vọng lỗi")
	}
	if n := count(t, e.pool, "SELECT count(*) FROM engine_run"); n != 0 {
		t.Fatalf("engine_run=%d", n)
	}
	if n := count(t, e.pool, "SELECT count(*) FROM finding"); n != 0 {
		t.Fatalf("finding=%d", n)
	}
}

// TestWriteRows: engine_run, finding, edge được ghi đúng giá trị.
func TestWriteRows(t *testing.T) {
	e := setup(t)
	id, err := writer.Write(context.Background(), e.pool, e.snap, result(e.fp), []string{"PUB-WIDE", "DUPLICATE"}, cfg(t, 2, "active"))
	if err != nil {
		t.Fatal(err)
	}
	if n := count(t, e.pool, `SELECT count(*) FROM engine_run WHERE run_id = $1 AND run_kind = 'engine' AND input_hash = 'H1'
		AND config_version_id = 2 AND ruleset_version_id = 5 AND policy_set_version = $2 AND cardinality(evaluated_policies) = 2
		AND issues::text LIKE '%ROUTES%'`, id, cfg(t, 2, "active").Config.SHA256); n != 1 {
		t.Fatal("engine_run sai")
	}
	if n := count(t, e.pool, "SELECT count(*) FROM edge WHERE run_id = $1 AND dport = '{[22,23),[80,82)}'::int4multirange AND src = ARRAY['10.0.0.0/8']::cidr[]", id); n != 1 {
		t.Fatal("edge sai")
	}
}

// TestPrimaryColumns: finding phụ có primary = false và primary_key trỏ finding chính.
func TestPrimaryColumns(t *testing.T) {
	e := setup(t)
	id, err := writer.Write(context.Background(), e.pool, e.snap, result(e.fp), []string{"PUB-WIDE"}, cfg(t, 2, "active"))
	if err != nil {
		t.Fatal(err)
	}
	if n := count(t, e.pool, `SELECT count(*) FROM finding WHERE run_id = $1 AND finding_key = 'k2' AND "primary" = false AND primary_key = 'k1'`, id); n != 1 {
		t.Fatal("finding phụ sai")
	}
	if n := count(t, e.pool, `SELECT count(*) FROM finding WHERE run_id = $1 AND finding_key = 'k1' AND "primary" AND primary_key IS NULL`, id); n != 1 {
		t.Fatal("finding chính sai")
	}
}

// TestWriteReusedNoFindings: run dùng lại có reused_from_run_id, không finding/edge, sao hash và danh sách.
func TestWriteReusedNoFindings(t *testing.T) {
	e := setup(t)
	root, err := writer.Write(context.Background(), e.pool, e.snap, result(e.fp), []string{"PUB-WIDE"}, cfg(t, 2, "active"))
	if err != nil {
		t.Fatal(err)
	}
	from := runstore.RunRef{ID: root, InputHash: "H1", EvaluatedPolicies: []string{"PUB-WIDE"}, Skipped: result(e.fp).Skipped}
	id, err := writer.WriteReused(context.Background(), e.pool, e.snap, from, cfg(t, 1, "archived"))
	if err != nil || id == root {
		t.Fatalf("id=%d err=%v", id, err)
	}
	if n := count(t, e.pool, `SELECT count(*) FROM engine_run WHERE run_id = $1 AND reused_from_run_id = $2 AND input_hash = 'H1'
		AND config_version_id = 1 AND skipped::text LIKE '%PUB-MGMT%'`, id, root); n != 1 {
		t.Fatal("engine_run reused sai")
	}
	if n := count(t, e.pool, "SELECT count(*) FROM finding WHERE run_id = $1", id); n != 0 {
		t.Fatalf("finding=%d", n)
	}
}

// TestEvalStatusOnlyForActive: archived không ghi eval_status; active ghi theo ưu tiên duplicate (Review Focus 6).
func TestEvalStatusOnlyForActive(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	id, err := writer.Write(ctx, e.pool, e.snap, result(e.fp), []string{"PUB-WIDE"}, cfg(t, 1, "archived"))
	if err != nil {
		t.Fatal(err)
	}
	if n := count(t, e.pool, "SELECT count(*) FROM fw_rule WHERE eval_status IS NOT NULL"); n != 0 {
		t.Fatalf("archived đã ghi eval_status (%d)", n)
	}
	if n := count(t, e.pool, "SELECT count(*) FROM engine_run WHERE run_id = $1 AND config_version_id = 1", id); n != 1 {
		t.Fatal("config_version_id sai")
	}
	id2, err := writer.Write(ctx, e.pool, e.snap, result(e.fp), []string{"PUB-WIDE"}, cfg(t, 2, "active"))
	if err != nil {
		t.Fatal(err)
	}
	if n := count(t, e.pool, "SELECT count(*) FROM fw_rule WHERE eval_status = 'duplicate' AND eval_detail->>'finding_key' = 'k2'"); n != 1 {
		t.Fatal("active chưa ghi eval_status")
	}
	if n := count(t, e.pool, "SELECT count(*) FROM engine_run WHERE run_id = $1 AND config_version_id = 2", id2); n != 1 {
		t.Fatal("config_version_id sai")
	}
}
