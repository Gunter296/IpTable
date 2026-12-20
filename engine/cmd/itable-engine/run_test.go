package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"itablev2/engine/internal/db/testdb"
)

const (
	twoSnapSQL = "../../../testdata/sql/two-snapshots.sql"
	cfgA       = `{"version":"1.0"}`
	cfgB       = `{"version":"1.0","policies":{"PUB-MGMT":{"enabled":false}}}`
)

// runOut là JSON stdout của lệnh run.
type runOut struct {
	RunID      int64    `json:"run_id"`
	Reused     bool     `json:"reused"`
	ReusedFrom *int64   `json:"reused_from_run_id"`
	ConfigVer  int      `json:"config_version"`
	Evaluated  []string `json:"evaluated_policies"`
	Skipped    []struct {
		PolicyCode string `json:"policy_code"`
	} `json:"skipped"`
	Findings int `json:"findings"`
	Edges    int `json:"edges"`
}

// fixture dựng DB test có dữ liệu two-snapshots và phiên bản config 1 active.
func fixture(t *testing.T) (*pgxpool.Pool, string) {
	pool, dsn := testdb.NewWithDSN(t)
	testdb.LoadSQL(t, pool, twoSnapSQL)
	sql(t, pool, `INSERT INTO risk_config_version(version, status, content, content_sha256) VALUES (1, 'active', $1::jsonb, 'x')`, cfgA)
	return pool, dsn
}

// sql chạy một câu lệnh có tham số.
func sql(t *testing.T, pool *pgxpool.Pool, q string, args ...any) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), q, args...); err != nil {
		t.Fatal(err)
	}
}

// count đếm dòng theo câu truy vấn.
func count(t *testing.T, pool *pgxpool.Pool, q string) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(), q).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// invoke chạy runCmd với DSN và tham số, trả mã thoát, stdout đã giải mã (nếu mã 0) và stderr.
func invoke(t *testing.T, dsn string, args ...string) (int, runOut, string) {
	t.Helper()
	var out, errb bytes.Buffer
	env := func(k string) string {
		return map[string]string{"ITABLE_DSN": dsn, "ITABLE_SCHEMAS": "../../../schemas"}[k]
	}
	code := runCmd(context.Background(), args, env, &out, &errb)
	var r runOut
	if code == 0 {
		if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &r); err != nil {
			t.Fatalf("stdout không phải JSON một dòng: %q (%v)", out.String(), err)
		}
	}
	return code, r, errb.String()
}

// TestRunTwiceReuses: lần 1 chạy mới, lần 2 dùng lại và trỏ về run lần 1.
func TestRunTwiceReuses(t *testing.T) {
	pool, dsn := fixture(t)
	c1, r1, e1 := invoke(t, dsn, "--snapshot-id", "2")
	if c1 != 0 || r1.Reused || r1.ConfigVer != 1 {
		t.Fatalf("lần 1: code=%d r=%+v err=%s", c1, r1, e1)
	}
	c2, r2, e2 := invoke(t, dsn, "--snapshot-id", "2")
	if c2 != 0 || !r2.Reused || r2.ReusedFrom == nil || *r2.ReusedFrom != r1.RunID || r2.RunID == r1.RunID {
		t.Fatalf("lần 2: code=%d r=%+v err=%s", c2, r2, e2)
	}
	if r2.Findings != r1.Findings || len(r2.Evaluated) != len(r1.Evaluated) {
		t.Fatalf("kết quả reuse lệch: %+v vs %+v", r1, r2)
	}
	if n := count(t, pool, "SELECT count(*) FROM engine_run"); n != 2 {
		t.Fatalf("engine_run=%d", n)
	}
}

// TestForceBypassesReuse: --force luôn chạy mới.
func TestForceBypassesReuse(t *testing.T) {
	_, dsn := fixture(t)
	invoke(t, dsn, "--snapshot-id", "2")
	_, r, _ := invoke(t, dsn, "--snapshot-id", "2", "--force")
	if r.Reused {
		t.Fatal("--force vẫn reuse")
	}
}

// TestCounterChangeStillReuses: đổi comment rule trong DB không làm chạy lại.
func TestCounterChangeStillReuses(t *testing.T) {
	pool, dsn := fixture(t)
	invoke(t, dsn, "--snapshot-id", "2")
	sql(t, pool, "UPDATE fw_rule SET comment = 'đổi ghi chú'")
	if _, r, _ := invoke(t, dsn, "--snapshot-id", "2"); !r.Reused {
		t.Fatal("đổi comment làm Engine chạy lại")
	}
}

// swapActive lưu trữ phiên bản active hiện tại và thêm phiên bản mới active với nội dung content.
func swapActive(t *testing.T, pool *pgxpool.Pool, version int, content string) {
	sql(t, pool, "UPDATE risk_config_version SET status = 'archived' WHERE status = 'active'")
	sql(t, pool, `INSERT INTO risk_config_version(version, status, content, content_sha256) VALUES ($1, 'active', $2::jsonb, 'x')`, version, content)
}

// TestConfigChangeNoReuse: nội dung khác -> chạy mới; nội dung giống phiên bản trước -> reuse (Review Focus 7).
func TestConfigChangeNoReuse(t *testing.T) {
	pool, dsn := fixture(t)
	invoke(t, dsn, "--snapshot-id", "2")
	swapActive(t, pool, 2, cfgB)
	if _, r, _ := invoke(t, dsn, "--snapshot-id", "2"); r.Reused || r.ConfigVer != 2 {
		t.Fatalf("config đổi nội dung mà reuse: %+v", r)
	}
	swapActive(t, pool, 3, cfgB)
	if _, r, _ := invoke(t, dsn, "--snapshot-id", "2"); !r.Reused || r.ConfigVer != 3 {
		t.Fatalf("config cùng nội dung phải reuse: %+v", r)
	}
}

// TestBadConfigExit1: active sai schema / không có active / --config-version trỏ draft -> mã 1, không ghi gì (Review Focus 4).
func TestBadConfigExit1(t *testing.T) {
	pool, dsn := fixture(t)
	sql(t, pool, "UPDATE risk_config_version SET status = 'archived'")
	if c, _, _ := invoke(t, dsn, "--snapshot-id", "2"); c != 1 {
		t.Fatalf("không có active: mã %d", c)
	}
	sql(t, pool, `INSERT INTO risk_config_version(version, status, content, content_sha256) VALUES (2, 'active', '{"policies":{}}', 'x')`)
	if c, _, _ := invoke(t, dsn, "--snapshot-id", "2"); c != 1 {
		t.Fatalf("sai schema: mã %d", c)
	}
	sql(t, pool, `INSERT INTO risk_config_version(version, status, content, content_sha256) VALUES (3, 'draft', '{"version":"1.0"}', 'x')`)
	if c, _, _ := invoke(t, dsn, "--snapshot-id", "2", "--config-version", "3"); c != 1 {
		t.Fatalf("draft: mã %d", c)
	}
	if n := count(t, pool, "SELECT count(*) FROM engine_run"); n != 0 {
		t.Fatalf("engine_run=%d", n)
	}
}

// TestMissingSnapshotExit1: snapshot không tồn tại hoặc COLLECTION_FAILED -> mã 1.
func TestMissingSnapshotExit1(t *testing.T) {
	_, dsn := fixture(t)
	for _, id := range []int{99, 3} {
		if c, _, _ := invoke(t, dsn, "--snapshot-id", strconv.Itoa(id)); c != 1 {
			t.Fatalf("snapshot %d: mã %d", id, c)
		}
	}
	if c, _, _ := invoke(t, dsn); c != 1 {
		t.Fatalf("thiếu --snapshot-id: mã %d", c)
	}
}

// TestDbDownExit2: DSN sai -> mã 2.
func TestDbDownExit2(t *testing.T) {
	testdb.New(t) // chỉ để skip khi không có DB test
	if c, _, _ := invoke(t, "postgresql://nobody@127.0.0.1:1/none?connect_timeout=2", "--snapshot-id", "2"); c != 2 {
		t.Fatalf("mã %d, want 2", c)
	}
}

// TestRoutesTruncatedSkips: ROUTES truncated -> FAKE-PRIVATE (cần ROUTES) nằm trong skipped, không nằm trong evaluated_policies;
// PUB-MGMT vẫn chạy (gắn partial) nên nằm trong evaluated_policies và không nằm trong skipped (spec exposure 5.6, D-249).
func TestRoutesTruncatedSkips(t *testing.T) {
	pool, dsn := fixture(t)
	sql(t, pool, "INSERT INTO manifest_section(manifest_id, section_code, status) VALUES (2, 'ROUTES', 'truncated')")
	_, r, e := invoke(t, dsn, "--snapshot-id", "2")
	skipped := map[string]bool{}
	for _, s := range r.Skipped {
		skipped[s.PolicyCode] = true
	}
	if !skipped["FAKE-PRIVATE"] {
		t.Fatalf("FAKE-PRIVATE phải skipped: skipped=%+v err=%s", r.Skipped, e)
	}
	if skipped["PUB-MGMT"] {
		t.Fatalf("PUB-MGMT vẫn chạy khi thiếu ROUTES, không được skipped: %+v", r.Skipped)
	}
	evaluated := map[string]bool{}
	for _, p := range r.Evaluated {
		evaluated[p] = true
	}
	if evaluated["FAKE-PRIVATE"] {
		t.Fatal("evaluated_policies có FAKE-PRIVATE")
	}
	if !evaluated["PUB-MGMT"] {
		t.Fatalf("evaluated_policies thiếu PUB-MGMT: %v", r.Evaluated)
	}
}

// TestRunFailureLastLineIsJSON: lỗi thì dòng stderr cuối là JSON có stage/error/exit_code để Loader ghi nhật ký lỗi (D-281).
func TestRunFailureLastLineIsJSON(t *testing.T) {
	_, dsn := fixture(t)
	code, _, e := invoke(t, dsn, "--snapshot-id", "2", "--config-version", "99")
	lines := strings.Split(strings.TrimSpace(e), "\n")
	var last struct {
		Msg, Stage, Error string
		ExitCode          int `json:"exit_code"`
	}
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &last); err != nil {
		t.Fatalf("dòng cuối không phải JSON: %q", lines[len(lines)-1])
	}
	if code != 1 || last.Msg != "run failed" || last.Stage != "config" || last.ExitCode != 1 || last.Error == "" {
		t.Fatalf("code=%d last=%+v", code, last)
	}
}

// TestRunSuccessLogsSteps: chạy thành công vẫn có log JSON từng bước ở stderr (không lẫn vào stdout).
func TestRunSuccessLogsSteps(t *testing.T) {
	_, dsn := fixture(t)
	code, _, e := invoke(t, dsn, "--snapshot-id", "2")
	for _, want := range []string{`"msg":"config loaded"`, `"msg":"input loaded"`, `"msg":"evaluated"`, `"msg":"run done"`} {
		if code != 0 || !strings.Contains(e, want) {
			t.Fatalf("thiếu %s trong stderr (code=%d): %s", want, code, e)
		}
	}
}
