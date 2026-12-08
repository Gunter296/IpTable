package runstore_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"itablev2/engine/internal/db/testdb"
	"itablev2/engine/internal/runstore"
)

// seed tạo một server và trả server_id.
func seed(t *testing.T, pool *pgxpool.Pool) int64 {
	t.Helper()
	var id int64
	if err := pool.QueryRow(context.Background(), "INSERT INTO server(ip) VALUES ('10.0.0.1') RETURNING server_id").Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// addRun chèn một engine_run và trả run_id.
func addRun(t *testing.T, pool *pgxpool.Pool, server int64, kind, hash string, from *int64) int64 {
	t.Helper()
	var id int64
	err := pool.QueryRow(context.Background(), `INSERT INTO engine_run(server_id, run_kind, input_hash, reused_from_run_id,
		evaluated_policies, skipped) VALUES ($1,$2,$3,$4,ARRAY['PUB-MGMT'],
		'[{"policy_code":"PUB-WIDE","missing_sections":[{"code":"ROUTES","status":"truncated"}],"reason":"required_section_unavailable"}]'::jsonb)
		RETURNING run_id`, server, kind, hash, from).Scan(&id)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// TestIgnoresLoaderRuns: run loader sau run engine bị bỏ qua (Review Focus 2).
func TestIgnoresLoaderRuns(t *testing.T) {
	pool := testdb.New(t)
	sid := seed(t, pool)
	engineRun := addRun(t, pool, sid, "engine", "hashA", nil)
	addRun(t, pool, sid, "loader", "", nil)
	ref, err := runstore.LastEngineRun(context.Background(), pool, sid)
	if err != nil || ref == nil || ref.ID != engineRun || ref.InputHash != "hashA" {
		t.Fatalf("ref=%+v err=%v", ref, err)
	}
	if len(ref.EvaluatedPolicies) != 1 || len(ref.Skipped) != 1 || ref.Skipped[0].PolicyCode != "PUB-WIDE" {
		t.Fatalf("ref=%+v", ref)
	}
}

// TestNoRun: server chưa có run engine -> nil.
func TestNoRun(t *testing.T) {
	pool := testdb.New(t)
	sid := seed(t, pool)
	addRun(t, pool, sid, "loader", "", nil)
	ref, err := runstore.LastEngineRun(context.Background(), pool, sid)
	if err != nil || ref != nil {
		t.Fatalf("ref=%+v err=%v", ref, err)
	}
}

// TestReusedPointsToRoot: run dùng lại trỏ về run gốc mang finding, hash vẫn là hash của lần gần nhất.
func TestReusedPointsToRoot(t *testing.T) {
	pool := testdb.New(t)
	sid := seed(t, pool)
	root := addRun(t, pool, sid, "engine", "hashA", nil)
	addRun(t, pool, sid, "engine", "hashA", &root)
	ref, err := runstore.LastEngineRun(context.Background(), pool, sid)
	if err != nil || ref.ID != root {
		t.Fatalf("ref=%+v err=%v", ref, err)
	}
}

// TestCounts: đếm finding/edge của một run.
func TestCounts(t *testing.T) {
	pool := testdb.New(t)
	sid := seed(t, pool)
	run := addRun(t, pool, sid, "engine", "h", nil)
	if _, err := pool.Exec(context.Background(), `INSERT INTO finding(run_id, finding_key, policy_code) VALUES ($1,'a','X'),($1,'b','X')`, run); err != nil {
		t.Fatal(err)
	}
	f, e, err := runstore.Counts(context.Background(), pool, run)
	if err != nil || f != 2 || e != 0 {
		t.Fatalf("f=%d e=%d err=%v", f, e, err)
	}
}
