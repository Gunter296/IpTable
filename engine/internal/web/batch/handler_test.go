package batch_test

import (
	"testing"

	"itablev2/engine/internal/web/contract"
	"itablev2/engine/internal/web/webtest"
)

const pw = "Correct-Horse-9"

// seeded trả client viewer đã đăng nhập trên dữ liệu mẫu.
func seeded(t *testing.T) (*webtest.Env, *webtest.Client) {
	e := webtest.NewSeeded(t)
	e.AddUser("vic", pw, "viewer", false)
	return e, e.Login("vic", pw)
}

// TestOnlyCompletedBatches: chỉ đợt completed, mới nhất trước, is_latest đúng một.
func TestOnlyCompletedBatches(t *testing.T) {
	_, c := seeded(t)
	r := c.Do("GET", "/api/batches", nil)
	contract.AssertShape(t, "GET /api/batches", r.Body)
	var bs []struct {
		ID       string `json:"id"`
		IsLatest bool   `json:"is_latest"`
		Hosts    int    `json:"host_count"`
	}
	r.JSON(t, &bs)
	if len(bs) != 3 || bs[0].ID != "B-20261208" || !bs[0].IsLatest || bs[1].IsLatest || bs[0].Hosts != 3 {
		t.Fatalf("%+v", bs)
	}
}

// TestSummaryBands: 4 host điểm 10/25/50/80 → mỗi hạng một.
func TestSummaryBands(t *testing.T) {
	e, c := seeded(t)
	e.Pool.Exec(e.Ctx, `INSERT INTO batch_server_summary(batch_id,server_id,snapshot_status,config_version_id,host_score,host_band)
		VALUES ('B-20261208',1,'ok',1,0,'low')`)
	for sid, sc := range map[int]int{1: 10, 2: 25, 3: 50, 4: 80} {
		e.Pool.Exec(e.Ctx, `UPDATE batch_server_summary SET host_score=$2 WHERE batch_id='B-20261208' AND server_id=$1`, sid, sc)
	}
	r := c.Do("GET", "/api/batches/B-20261208/summary", nil)
	contract.AssertShape(t, "GET /api/batches/{id}/summary", r.Body)
	var s struct {
		Bands map[string]int        `json:"score_bands"`
		Top   []struct{ Score int } `json:"top_hosts"`
	}
	r.JSON(t, &s)
	for _, k := range []string{"low", "medium", "high", "critical"} {
		if s.Bands[k] != 1 {
			t.Fatalf("%v", s.Bands)
		}
	}
	if len(s.Top) != 4 || s.Top[0].Score != 80 {
		t.Fatalf("top %+v", s.Top)
	}
}

// TestExceptionNotCounted: finding có ngoại lệ không tính critical/high mà tính whitelisted.
func TestExceptionNotCounted(t *testing.T) {
	e, c := seeded(t)
	get := func() (cr, hi, wl int) {
		var s struct {
			Cards struct{ Critical, High, Whitelisted int }
		}
		c.Do("GET", "/api/batches/B-20261208/summary", nil).JSON(t, &s)
		return s.Cards.Critical, s.Cards.High, s.Cards.Whitelisted
	}
	cr0, _, wl0 := get()
	if cr0 == 0 || wl0 != 0 {
		t.Fatalf("điểm xuất phát %d %d", cr0, wl0)
	}
	e.Pool.Exec(e.Ctx, `INSERT INTO finding_exception(server_id,finding_key,policy_code,reason,expires_at)
		SELECT server_id, finding_key, policy_code,'t',CURRENT_DATE+30 FROM batch_open_finding
		WHERE batch_id='B-20261208' AND severity='critical' LIMIT 1`)
	cr1, _, wl1 := get()
	if cr1 != cr0-1 || wl1 != 1 {
		t.Fatalf("sau ngoại lệ: %d %d", cr1, wl1)
	}
}

// TestTrendLast8: xu hướng theo thứ tự cũ → mới, nhãn DD/MM.
func TestTrendLast8(t *testing.T) {
	_, c := seeded(t)
	var s struct {
		Trend []struct {
			Batch string
			High  int `json:"high_hosts"`
		}
	}
	c.Do("GET", "/api/batches/B-20261208/summary", nil).JSON(t, &s)
	if len(s.Trend) != 3 || s.Trend[0].Batch != "24/11" || s.Trend[2].Batch != "08/12" {
		t.Fatalf("%+v", s.Trend)
	}
}

// TestNoticesAbsent: host có snapshot đợt trước nhưng vắng đợt này → absent +1; partial đếm đúng.
func TestNoticesAbsent(t *testing.T) {
	_, c := seeded(t)
	var s struct{ Notices struct{ Absent, Partial int } }
	c.Do("GET", "/api/batches/B-20261208/summary", nil).JSON(t, &s)
	if s.Notices.Absent != 1 || s.Notices.Partial != 1 {
		t.Fatalf("%+v", s.Notices)
	}
}

// TestSummaryUnknownBatch: đợt không có → 404 not_found.
func TestSummaryUnknownBatch(t *testing.T) {
	_, c := seeded(t)
	if r := c.Do("GET", "/api/batches/B-NOPE/summary", nil); r.Code != 404 || r.ErrCode() != "not_found" {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
}
