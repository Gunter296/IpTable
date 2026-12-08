package finding_test

import (
	"fmt"
	"testing"
	"time"

	"itablev2/engine/internal/web/contract"
	"itablev2/engine/internal/web/webtest"
)

const pw = "Correct-Horse-9"

// setup tạo env mẫu với viewer, operator, admin.
func setup(t *testing.T) (*webtest.Env, *webtest.Client, *webtest.Client) {
	e := webtest.NewSeeded(t)
	e.AddUser("vic", pw, "viewer", false)
	e.AddUser("adm", pw, "admin", false)
	return e, e.Login("vic", pw), e.Login("adm", pw)
}

// findings tải danh sách finding và trả items.
type fobj struct {
	Key, Host, Policy, Severity, Group, Lifecycle string
	OpenBatches                                   int `json:"open_batches"`
	Whitelisted                                   bool
	PastNote                                      *string `json:"past_note"`
	Evidence                                      []map[string]any
	Secondary                                     []map[string]any
	History                                       struct {
		Cells  []string
		Events []map[string]string
	}
}

// list gọi /api/findings và giải mã.
func list(t *testing.T, c *webtest.Client, q string) (items []fobj, total int, raw []byte) {
	r := c.Do("GET", "/api/findings"+q, nil)
	var p struct {
		Items    []fobj
		Total    int
		PageSize int `json:"page_size"`
	}
	r.JSON(t, &p)
	if r.Code != 200 {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	return p.Items, p.Total, r.Body
}

// TestFindingsIncludeDetail: item có evidence và history.cells đủ 8; hợp đồng; mặc định 50/trang.
func TestFindingsIncludeDetail(t *testing.T) {
	_, v, _ := setup(t)
	items, total, body := list(t, v, "")
	contract.AssertShape(t, "GET /api/findings", body)
	if total != 6 || len(items) != 6 {
		t.Fatalf("total=%d", total)
	}
	for _, f := range items {
		if len(f.History.Cells) != 8 || len(f.Evidence) == 0 {
			t.Fatalf("%+v", f)
		}
	}
	if items[0].Severity != "Critical" {
		t.Fatalf("sắp theo độ nặng: %s", items[0].Severity)
	}
}

// TestFindingFilters: lọc severity/policy/group/host.
func TestFindingFilters(t *testing.T) {
	_, v, _ := setup(t)
	for q, want := range map[string]int{"?severity=High": 2, "?policy=PUB-SVC": 1, "?group=anomaly": 2, "?host=db-c": 0, "?host=web-a": 5, "?severity=critical&host=10.9.0.11": 1} {
		if _, total, _ := list(t, v, q); total != want {
			t.Errorf("%s: %d, cần %d", q, total, want)
		}
	}
}

// TestWhitelistedHiddenByDefault: ẩn finding có ngoại lệ; show_whitelisted=1 hiện lại.
func TestWhitelistedHiddenByDefault(t *testing.T) {
	e, v, _ := setup(t)
	_, _ = e.Pool.Exec(e.Ctx, `INSERT INTO finding_exception(server_id,finding_key,policy_code,reason,expires_at,created_at)
		VALUES (4,'5ec00000000000000000a002','PUB-SVC','r','2026-12-30','2026-12-08 01:00+00')`)
	if _, total, _ := list(t, v, ""); total != 5 {
		t.Fatalf("ẩn: %d", total)
	}
	items, total, _ := list(t, v, "?show_whitelisted=1")
	if total != 6 {
		t.Fatalf("hiện: %d", total)
	}
	for _, f := range items {
		if f.Key == "5ec00000000000000000a002" && !f.Whitelisted {
			t.Fatal("phải đánh dấu whitelisted")
		}
	}
}

// TestLifecycleLabels: nhãn vòng đời theo lịch sử 8 đợt.
func TestLifecycleLabels(t *testing.T) {
	_, v, _ := setup(t)
	items, _, _ := list(t, v, "")
	got := map[string]fobj{}
	for _, f := range items {
		got[f.Policy+"/"+f.Host] = f
	}
	if f := got["PUB-SVC/web-a"]; f.Lifecycle != "new" || f.OpenBatches != 1 {
		t.Fatalf("PUB-SVC mới: %+v", f)
	}
	if f := got["NO-FINAL-DROP/web-a"]; f.Lifecycle != "open_3" || f.OpenBatches != 3 {
		t.Fatalf("NO-FINAL-DROP mở 3 đợt: %+v", f)
	}
	if f := got["SHADOWED/web-a"]; f.Lifecycle != "open_2" {
		t.Fatalf("SHADOWED: %+v", f)
	}
	if _, total, _ := list(t, v, "?lifecycle=new"); total != 1 {
		t.Fatalf("lọc new: %d", total)
	}
	if got["NO-FINAL-DROP/web-a"].History.Cells[7] != "open" || got["NO-FINAL-DROP/web-a"].History.Cells[4] != "closed" {
		t.Fatalf("cells %v", got["NO-FINAL-DROP/web-a"].History.Cells)
	}
}

// TestPastNoteOldBatch: đợt cũ có past_note, đợt mới nhất thì null.
func TestPastNoteOldBatch(t *testing.T) {
	_, v, _ := setup(t)
	old, _, _ := list(t, v, "?batch=B-20261201")
	if len(old) == 0 || old[0].PastNote == nil {
		t.Fatal("thiếu past_note")
	}
	cur, _, _ := list(t, v, "")
	if cur[0].PastNote != nil {
		t.Fatal("đợt mới nhất không có past_note")
	}
}

// TestByShadowerGroups: nhóm theo rule che; chain không tới được.
func TestByShadowerGroups(t *testing.T) {
	e, v, _ := setup(t)
	_, err := e.Pool.Exec(e.Ctx, `INSERT INTO fw_chain(chain_id,version_id,source_origin,family,table_name,chain_name,builtin) VALUES (40,13,'runtime','ip','filter','ORPHAN',false);
		INSERT INTO fw_rule(chain_id,version_id,position,raw,fingerprint,occurrence,verdict_kind) VALUES (40,13,1,'-A ORPHAN -j ACCEPT','orph000000000001',1,'accept'),(40,13,2,'-A ORPHAN -j DROP','orph000000000002',1,'drop')`)
	if err != nil {
		t.Fatal(err)
	}
	r := v.Do("GET", "/api/anomalies/by-shadower", nil)
	contract.AssertShape(t, "GET /api/anomalies/by-shadower", r.Body)
	var p struct {
		Groups []struct {
			ShadowerFP  string `json:"shadower_fp"`
			Host, Chain string
			Count       int
			Findings    []struct{ Key string }
		}
		Unreachable []struct {
			Host       string
			TableChain string `json:"table_chain"`
			RulesCount int    `json:"rules_count"`
		} `json:"unreachable_chains"`
	}
	r.JSON(t, &p)
	if len(p.Groups) != 1 || p.Groups[0].ShadowerFP != "3c7c39b321241704" || p.Groups[0].Count != 1 || p.Groups[0].Host != "web-a" {
		t.Fatalf("%s", r.Body)
	}
	if len(p.Unreachable) != 1 || p.Unreachable[0].TableChain != "filter:ORPHAN" || p.Unreachable[0].RulesCount != 2 {
		t.Fatalf("%s", r.Body)
	}
}

// exceptionBody dựng thân tạo ngoại lệ.
func exceptionBody(keys []string, reason, exp string) map[string]any {
	return map[string]any{"finding_keys": keys, "reason": reason, "expires_at": exp}
}

// TestExceptionValidation: thiếu lý do → validation_error; quá 2 năm → max_2_years; đủ 2 năm → ok.
func TestExceptionValidation(t *testing.T) {
	e, _, a := setup(t)
	today := e.Clock.Now().UTC()
	r := a.Do("POST", "/api/exceptions", exceptionBody([]string{"5ec00000000000000000a002"}, "", "2027-01-01"))
	if r.Code != 400 || r.ErrCode() != "validation_error" {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	over := today.AddDate(2, 0, 1).Format("2006-01-02")
	r = a.Do("POST", "/api/exceptions", exceptionBody([]string{"5ec00000000000000000a002"}, "lý do", over))
	var er struct{ Error struct{ Code, Field string } }
	r.JSON(t, &er)
	if r.Code != 400 || er.Error.Code != "max_2_years" || er.Error.Field != "expires_at" {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	if r := a.Do("POST", "/api/exceptions", exceptionBody([]string{"khong-co"}, "lý do", "2027-01-01")); r.Code != 400 {
		t.Fatalf("key lạ: %d", r.Code)
	}
	if r := a.Do("POST", "/api/exceptions", exceptionBody([]string{"5ec00000000000000000a002"}, "lý do", "2020-01-01")); r.Code != 400 {
		t.Fatalf("quá khứ: %d", r.Code)
	}
	ok := a.Do("POST", "/api/exceptions", exceptionBody([]string{"5ec00000000000000000a002", "5ad0000000000000000a0001"}, "chấp nhận", today.AddDate(2, 0, 0).Format("2006-01-02")))
	contract.AssertShape(t, "POST /api/exceptions", ok.Body)
	if ok.Code != 200 {
		t.Fatalf("%d %s", ok.Code, ok.Body)
	}
	rows := e.AuditRows("create_exception")
	if len(rows) == 0 || rows[len(rows)-1]["result"] != "ok" || rows[len(rows)-1]["object"] == "" {
		t.Fatalf("%v", rows)
	}
}

// TestExceptionLifecycle: tạo → liệt kê (gộp key) → thu hồi → không còn ẩn finding.
func TestExceptionLifecycle(t *testing.T) {
	e, v, a := setup(t)
	exp := e.Clock.Now().AddDate(0, 6, 0).Format("2006-01-02")
	var cr struct{ ID string }
	a.Do("POST", "/api/exceptions", exceptionBody([]string{"5ec00000000000000000a002", "5ad0000000000000000a0001"}, "lý do", exp)).JSON(t, &cr)
	r := v.Do("GET", "/api/exceptions", nil)
	contract.AssertShape(t, "GET /api/exceptions", r.Body)
	var p struct {
		Items []struct {
			ID          string
			FindingKeys []string `json:"finding_keys"`
			Host        string
			CreatedBy   string  `json:"created_by"`
			RevokedAt   *string `json:"revoked_at"`
		}
		Total int
	}
	r.JSON(t, &p)
	if p.Total != 1 || len(p.Items[0].FindingKeys) != 2 || p.Items[0].ID != cr.ID || p.Items[0].CreatedBy != "adm" || p.Items[0].Host != "web-a" {
		t.Fatalf("%s", r.Body)
	}
	if _, total, _ := list(t, v, ""); total != 4 {
		t.Fatalf("ẩn 2 finding: %d", total)
	}
	if r := v.Do("POST", "/api/exceptions/"+cr.ID+"/revoke", nil); r.Code != 403 {
		t.Fatalf("viewer thu hồi: %d", r.Code)
	}
	rv := a.Do("POST", "/api/exceptions/"+cr.ID+"/revoke", nil)
	contract.AssertShape(t, "POST /api/exceptions/{id}/revoke", rv.Body)
	if rv.Code != 200 {
		t.Fatalf("%d %s", rv.Code, rv.Body)
	}
	if _, total, _ := list(t, v, ""); total != 6 {
		t.Fatalf("hiện lại: %d", total)
	}
	if r := a.Do("POST", "/api/exceptions/"+cr.ID+"/revoke", nil); r.Code != 409 {
		t.Fatalf("thu hồi lần 2: %d", r.Code)
	}
	if r := a.Do("POST", "/api/exceptions/EX-9999/revoke", nil); r.Code != 404 {
		t.Fatalf("không có: %d", r.Code)
	}
	if rows := e.AuditRows("revoke_exception"); len(rows) < 2 {
		t.Fatalf("%v", rows)
	}
	_ = fmt.Sprint
	_ = time.Now
}
