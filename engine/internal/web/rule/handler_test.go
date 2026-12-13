package rule_test

import (
	"fmt"
	"net/url"
	"strings"
	"testing"

	"itablev2/engine/internal/web/contract"
	"itablev2/engine/internal/web/webtest"
)

const pw = "Correct-Horse-9"

// client trả viewer đã đăng nhập trên dữ liệu mẫu.
func client(t *testing.T) (*webtest.Env, *webtest.Client) {
	e := webtest.NewSeeded(t)
	e.AddUser("vic", pw, "viewer", false)
	return e, e.Login("vic", pw)
}

// search gọi /api/rules/search với truy vấn q.
func search(c *webtest.Client, q string, extra string) *webtest.Resp {
	return c.Do("GET", "/api/rules/search?q="+url.QueryEscape(q)+extra, nil)
}

// TestSearchBasics: tìm theo port, policy, host LIKE; hợp đồng.
func TestSearchBasics(t *testing.T) {
	_, c := client(t)
	r := search(c, "port = 22", "")
	contract.AssertShape(t, "GET /api/rules/search", r.Body)
	var p struct {
		Items []struct {
			Host, Policy, Severity string
			Fingerprint            string
		}
		Total    int
		PageSize int `json:"page_size"`
		Chart    []struct {
			Batch string
			Count int
		}
	}
	r.JSON(t, &p)
	if r.Code != 200 || p.Total == 0 || p.PageSize != 10 {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	if len(p.Chart) != 3 || p.Chart[2].Batch != "08/12" {
		t.Fatalf("chart %+v", p.Chart)
	}
	for q, want := range map[string]int{
		"host LIKE 'web%'":   8,
		"policy = 'PUB-SVC'": 1,
		"severity != 'Medium' AND host = 'web-a' AND chain = 'INPUT'": 5,
		"port = 8443":                            1,
		"action = 'drop' AND host = '10.9.0.11'": 1,
	} {
		var pp struct{ Total int }
		rr := search(c, q, "")
		rr.JSON(t, &pp)
		if rr.Code != 200 || pp.Total < want || (want == 0 && pp.Total != 0) {
			t.Errorf("%q: %d total=%d want>=%d %s", q, rr.Code, pp.Total, want, rr.Body)
		}
	}
}

// TestSearchSyntaxErrorsNoDB (Review Focus 2): 400 query_syntax có field q và pos đúng.
func TestSearchSyntaxErrorsNoDB(t *testing.T) {
	e, c := client(t)
	for q, pos := range map[string]int{"port = 22; DROP TABLE server": 9, "foo = 1": 0, "severity IN ('High')": 9, "host = 'abc": 7} {
		r := search(c, q, "")
		var er struct {
			Error struct {
				Code, Field string
				Pos         *int
			}
		}
		r.JSON(t, &er)
		if r.Code != 400 || er.Error.Code != "query_syntax" || er.Error.Field != "q" || er.Error.Pos == nil || *er.Error.Pos != pos {
			t.Errorf("%q: %d %s", q, r.Code, r.Body)
		}
	}
	var n int
	_ = e.Pool.QueryRow(e.Ctx, `SELECT count(*) FROM server`).Scan(&n)
	if n != 4 {
		t.Fatal("bảng server bị đổi")
	}
}

// TestSearchPageSize10: 24 kết quả → trang 3 có 4 dòng (nhân bản rule để đủ 24).
func TestSearchPageSize10(t *testing.T) {
	e, c := client(t)
	_, err := e.Pool.Exec(e.Ctx, `INSERT INTO fw_rule(chain_id,version_id,position,raw,fingerprint,occurrence,origin_tag,verdict_kind)
		SELECT 24, 13, 100+g, '-A INPUT -j ACCEPT #'||g, 'dup'||lpad(g::text,13,'0'), 1, 'user','accept' FROM generate_series(1,18) g`)
	if err != nil {
		t.Fatal(err)
	}
	var p struct {
		Items []any
		Total int
		Page  int
	}
	search(c, "host = 'web-a' AND chain = 'INPUT'", "&page=3").JSON(t, &p)
	if p.Total != 24 || p.Page != 3 || len(p.Items) != 4 {
		t.Fatalf("%+v", p)
	}
}

// TestSearchOldBatch: ?batch= đổi snapshot được xét.
func TestSearchOldBatch(t *testing.T) {
	_, c := client(t)
	var a, b struct{ Total int }
	search(c, "port = 22 AND host = 'web-a'", "&batch=B-20261201").JSON(t, &a)
	search(c, "port = 22 AND host = 'web-a'", "&batch=B-20261208").JSON(t, &b)
	if a.Total <= b.Total {
		t.Fatalf("12-01=%d 12-08=%d (rule SSH 203.0.113.7 đã bị bỏ)", a.Total, b.Total)
	}
}

// TestRuleDetail: chi tiết rule web-a PUB-SVC: title, finding, counters, history.
func TestRuleDetail(t *testing.T) {
	_, c := client(t)
	r := c.Do("GET", "/api/hosts/web-a/rules/5eed00000000a001", nil)
	contract.AssertShape(t, "GET /api/hosts/{h}/rules/{fp}", r.Body)
	var d struct {
		Title    string
		Findings []struct{ Key, Policy string }
		Counters struct{ Packets int64 }
		History  []string
		Policy   string
	}
	r.JSON(t, &d)
	if d.Title != "filter:INPUT#5" || len(d.Findings) != 1 || d.Findings[0].Policy != "PUB-SVC" || d.Counters.Packets != 7 || len(d.History) != 8 || d.Policy != "PUB-SVC" {
		t.Fatalf("%s", r.Body)
	}
	if r := c.Do("GET", "/api/hosts/web-a/rules/ffffffffffffffff", nil); r.Code != 404 {
		t.Fatalf("%d", r.Code)
	}
}

// TestRuleDetailServices: IP host có trong asset_service thì detail trả service; src/dst không có thì rỗng.
func TestRuleDetailServices(t *testing.T) {
	e, c := client(t)
	_, _ = e.Pool.Exec(e.Ctx, `DELETE FROM asset_service`)
	if _, err := e.Pool.Exec(e.Ctx, `INSERT INTO asset_service(ip, service_code, source) VALUES ('10.9.0.11','WEB','t')`); err != nil {
		t.Fatal(err)
	}
	r := c.Do("GET", "/api/hosts/web-a/rules/5eed00000000a001", nil)
	var d struct {
		Services struct {
			Host []struct {
				IP, ServiceCode string `json:"service_code"`
			}
		}
	}
	r.JSON(t, &d)
	if len(d.Services.Host) != 1 || d.Services.Host[0].ServiceCode != "WEB" {
		t.Fatalf("%s", r.Body)
	}
}

// TestRuleDetailShadow: rule bị che có shadowed_by; rule che có disables_rules.
func TestRuleDetailShadow(t *testing.T) {
	_, c := client(t)
	var shadowed struct {
		ShadowedBy []struct{ FP string } `json:"shadowed_by"`
	}
	c.Do("GET", "/api/hosts/web-a/rules/0e5771df8393f6a0", nil).JSON(t, &shadowed)
	if len(shadowed.ShadowedBy) != 1 || shadowed.ShadowedBy[0].FP != "3c7c39b321241704" {
		t.Fatalf("%+v", shadowed)
	}
	var cover struct {
		Disables      int                           `json:"disables_count"`
		DisablesRules []struct{ FP, Policy string } `json:"disables_rules"`
	}
	c.Do("GET", "/api/hosts/web-a/rules/3c7c39b321241704", nil).JSON(t, &cover)
	if cover.Disables != 1 || len(cover.DisablesRules) != 1 || cover.DisablesRules[0].Policy != "SHADOWED" {
		t.Fatalf("%+v", cover)
	}
	_ = strings.TrimSpace
	_ = fmt.Sprint
}
