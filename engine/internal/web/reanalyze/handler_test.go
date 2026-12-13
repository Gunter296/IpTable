package reanalyze_test

import (
	"testing"

	"itablev2/engine/internal/web/contract"
	"itablev2/engine/internal/web/webtest"
)

const pw = "Correct-Horse-9"

// setup tạo env mẫu có viewer và operator.
func setup(t *testing.T) (*webtest.Env, *webtest.Client, *webtest.Client) {
	e := webtest.NewSeeded(t)
	e.AddUser("vic", pw, "viewer", false)
	e.AddUser("opr", pw, "operator", false)
	return e, e.Login("vic", pw), e.Login("opr", pw)
}

// count đếm dòng eval_queue scope reanalyze.
func count(t *testing.T, e *webtest.Env) int {
	var n int
	if err := e.Pool.QueryRow(e.Ctx, `SELECT count(*) FROM eval_queue WHERE scope='reanalyze'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// TestReanalyzeLatestOnly: đợt cũ → 409 latest_batch_only, không chèn hàng đợi (Review Focus 3).
func TestReanalyzeLatestOnly(t *testing.T) {
	e, vic, opr := setup(t)
	before := count(t, e)
	r := opr.Do("POST", "/api/hosts/reanalyze", map[string]any{"hosts": []string{"web-a"}, "batch": "B-20261201"})
	if r.Code != 409 || r.ErrCode() != "latest_batch_only" {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	if count(t, e) != before {
		t.Fatal("không được chèn eval_queue")
	}
	if r := vic.Do("POST", "/api/hosts/reanalyze", map[string]any{"hosts": []string{"web-a"}}); r.Code != 403 {
		t.Fatalf("viewer: %d", r.Code)
	}
	if r := opr.Do("POST", "/api/hosts/reanalyze", map[string]any{"hosts": []string{}}); r.Code != 400 {
		t.Fatalf("rỗng: %d", r.Code)
	}
	if r := opr.Do("POST", "/api/hosts/reanalyze", map[string]any{"hosts": []string{"web-a"}, "batch": "B-nope"}); r.Code != 404 {
		t.Fatalf("batch lạ: %d", r.Code)
	}
}

// TestReanalyzeQueues: chèn eval_queue + host_reanalysis có config_version_id của bản active; host object phản ánh.
func TestReanalyzeQueues(t *testing.T) {
	e, _, opr := setup(t)
	r := opr.Do("POST", "/api/hosts/reanalyze", map[string]any{"hosts": []string{"web-a", "no-such", "web-a"}})
	if r.Code != 200 {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	contract.AssertShape(t, "POST /api/hosts/reanalyze", r.Body)
	var out struct {
		Queued  []string
		Skipped []struct{ Host, Reason string }
	}
	r.JSON(t, &out)
	if len(out.Queued) != 1 || out.Queued[0] != "web-a" || len(out.Skipped) != 1 || out.Skipped[0].Reason != "not_found" {
		t.Fatalf("%s", r.Body)
	}
	var ok bool
	err := e.Pool.QueryRow(e.Ctx, `SELECT q.force AND q.status='pending' AND q.config_version_id=(SELECT config_version_id FROM risk_config_version WHERE status='active')
	  AND h.config_version_id=q.config_version_id AND h.finished_at IS NULL AND h.snapshot_id=q.snapshot_id
	  FROM eval_queue q JOIN host_reanalysis h USING (server_id) WHERE q.scope='reanalyze'`).Scan(&ok)
	if err != nil || !ok {
		t.Fatalf("%v %v", ok, err)
	}
	var h struct{ Reanalyzing bool }
	opr.Do("GET", "/api/hosts/web-a", nil).JSON(t, &h)
	if !h.Reanalyzing {
		t.Fatal("host phải ở trạng thái reanalyzing")
	}
	if rows := e.AuditRows("reanalyze_hosts"); len(rows) != 1 || rows[0]["result"] != "ok" {
		t.Fatalf("%v", rows)
	}
}

// TestReanalyzeDedup: host đang chờ → skipped already_queued, không chèn thêm.
func TestReanalyzeDedup(t *testing.T) {
	e, _, opr := setup(t)
	body := map[string]any{"hosts": []string{"web-a"}}
	opr.Do("POST", "/api/hosts/reanalyze", body)
	n := count(t, e)
	r := opr.Do("POST", "/api/hosts/reanalyze", body)
	var out struct {
		Queued  []string
		Skipped []struct{ Host, Reason string }
	}
	r.JSON(t, &out)
	if r.Code != 200 || len(out.Queued) != 0 || len(out.Skipped) != 1 || out.Skipped[0].Reason != "already_queued" || count(t, e) != n {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
}
