package trace_test

import (
	"fmt"
	"strings"
	"testing"

	"itablev2/engine/internal/web/contract"
	"itablev2/engine/internal/web/webtest"
)

const pw = "Correct-Horse-9"

// setup tạo env mẫu và client viewer.
func setup(t *testing.T) (*webtest.Env, *webtest.Client) {
	e := webtest.NewSeeded(t)
	// Bản seed Web (version 13) không có cột match jsonb; dùng ruleset đầy đủ của samples (version 10) cho web-a.
	if _, err := e.Pool.Exec(e.Ctx, `UPDATE manifest_section SET version_id=10 WHERE manifest_id=11 AND section_code='IPTABLES_SAVE'`); err != nil {
		t.Fatal(err)
	}
	e.AddUser("vic", pw, "viewer", false)
	return e, e.Login("vic", pw)
}

// single là phản hồi chế độ một host.
type single struct {
	Mode, Host, IP string
	Verdict        *string
	NAT            map[string]any
	Confidence     string
	Reasons        []string
	Steps          []map[string]any
	OnHost         map[string]any `json:"on_host"`
}

// post gửi truy vấn tới /api/trace.
func post(c *webtest.Client, q string) *webtest.Resp {
	return c.Do("POST", "/api/trace", map[string]string{"q": q})
}

// TestTraceMissingFields: thiếu trường → query_syntax pos 0; rỗng → thông báo riêng.
func TestTraceMissingFields(t *testing.T) {
	_, c := setup(t)
	r := post(c, "src = '1.1.1.1'")
	var er struct {
		Error struct {
			Code, Message string
			Pos           *int
		}
	}
	r.JSON(t, &er)
	if r.Code != 400 || er.Error.Code != "query_syntax" || er.Error.Pos == nil || *er.Error.Pos != 0 ||
		!strings.Contains(er.Error.Message, "Thiếu trường bắt buộc cho Forensic: dst, proto, dport") {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	r = post(c, "  ")
	r.JSON(t, &er)
	if r.Code != 400 || er.Error.Message != "Vui lòng nhập điều kiện truy vấn: src, dst, proto, dport là bắt buộc." {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	if r := post(c, "src='1.1.1.1' OR dst='2.2.2.2'"); r.Code != 400 || r.ErrCode() != "query_syntax" {
		t.Fatalf("OR: %d %s", r.Code, r.Body)
	}
}

const base = "src = '10.20.30.100' AND dst = '10.9.0.11' AND proto = 'tcp' AND dport = 3306"

// TestTraceSingleVsMulti: có host '=' → single; không host → multi nhiều dòng.
func TestTraceSingleVsMulti(t *testing.T) {
	_, c := setup(t)
	r := post(c, base+" AND host = 'web-a'")
	contract.AssertShape(t, "POST /api/trace", r.Body)
	var s single
	r.JSON(t, &s)
	if r.Code != 200 || s.Mode != "single" || s.Host != "web-a" || s.IP != "10.9.0.11" || s.Verdict == nil || *s.Verdict != "ALLOW" || len(s.Steps) == 0 {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	if s.Steps[0]["fingerprint"] == "" || s.Steps[0]["raw"] == "" {
		t.Fatalf("%v", s.Steps)
	}
	sock, _ := s.OnHost["socket"].(map[string]any)
	if sock == nil || sock["port"] != float64(3306) {
		t.Fatalf("socket: %s", r.Body)
	}
	r = post(c, "src = '203.0.113.7' AND dst = '10.9.0.11' AND proto = 'tcp' AND dport = 22 AND host = '10.9.0.11'")
	r.JSON(t, &s)
	if s.Mode != "single" || s.Host != "web-a" {
		t.Fatalf("theo IP: %s", r.Body)
	}
	r = post(c, base)
	contract.AssertShape(t, "POST /api/trace", r.Body)
	var m struct {
		Mode string
		Rows []map[string]any
	}
	r.JSON(t, &m)
	if m.Mode != "multi" || len(m.Rows) != 4 {
		t.Fatalf("%s", r.Body)
	}
	r = post(c, base+" AND host LIKE 'web%'")
	r.JSON(t, &m)
	if m.Mode != "multi" || len(m.Rows) != 1 || m.Rows[0]["host"] != "web-a" {
		t.Fatalf("LIKE: %s", r.Body)
	}
	if r := post(c, base+" AND host = 'khong-co'"); r.Code != 404 {
		t.Fatalf("host lạ: %d", r.Code)
	}
}

// TestTraceMax200Hosts: quá 200 host → too_many_hosts.
func TestTraceMax200Hosts(t *testing.T) {
	e, c := setup(t)
	if _, err := e.Pool.Exec(e.Ctx, `INSERT INTO server(ip,dcim_name) SELECT ('10.50.'||(i/250)||'.'||(i%250+1))::inet, 'bulk-'||i FROM generate_series(0,250) i`); err != nil {
		t.Fatal(err)
	}
	r := post(c, base)
	if r.Code != 400 || r.ErrCode() != "too_many_hosts" {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
}

// TestTraceTimeSelectsSnapshot: time trước snapshot đầu tiên → verdict null "không còn dữ liệu".
func TestTraceTimeSelectsSnapshot(t *testing.T) {
	_, c := setup(t)
	r := post(c, base+" AND host = 'web-a' AND time = '2026-11-01 00:00'")
	var s single
	r.JSON(t, &s)
	if r.Code != 200 || s.Verdict != nil || len(s.Reasons) == 0 || s.Reasons[0] != "không còn dữ liệu" {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	r = post(c, base+" AND host = 'web-a' AND time = '2026-11-12 00:00'")
	r.JSON(t, &s)
	if s.Verdict == nil || *s.Verdict != "ALLOW" {
		t.Fatalf("%s", r.Body)
	}
	var m struct{ Rows []map[string]any }
	post(c, base+" AND time = '2026-11-01 00:00'").JSON(t, &m)
	if len(m.Rows) != 4 || m.Rows[0]["verdict"] != nil {
		t.Fatalf("multi: %v", m.Rows)
	}
}

// TestTraceOnHostMissing: cổng không có socket → socket null và lý do nêu snapshot.
func TestTraceOnHostMissing(t *testing.T) {
	_, c := setup(t)
	r := post(c, "src = '10.20.30.100' AND dst = '10.9.0.11' AND proto = 'tcp' AND dport = 9999 AND host = 'web-a'")
	var s single
	r.JSON(t, &s)
	joined := strings.Join(s.Reasons, "|")
	if s.OnHost["socket"] != nil || !strings.Contains(joined, "không có trong snapshot") {
		t.Fatalf("%s", r.Body)
	}
}

// TestTraceDropVerdict: rule DROP → verdict DROP.
func TestTraceDropVerdict(t *testing.T) {
	_, c := setup(t)
	r := post(c, "src = '10.20.30.9' AND dst = '10.9.0.11' AND proto = 'tcp' AND dport = 3306 AND host = 'web-a'")
	var s single
	r.JSON(t, &s)
	if s.Verdict == nil || *s.Verdict != "DROP" {
		t.Fatalf("%s", r.Body)
	}
}

// TestTraceAudited: ghi audit forensic_trace, object ≤ 64 ký tự đầu của q.
func TestTraceAudited(t *testing.T) {
	e, c := setup(t)
	q := base + " AND host = 'web-a'"
	post(c, q)
	rows := e.AuditRows("forensic_trace")
	if len(rows) != 1 || rows[0]["object"] != q[:64] || rows[0]["result"] != "ok" {
		t.Fatalf("%v", rows)
	}
	if r := e.Anon().Do("POST", "/api/trace", map[string]string{"q": q}); r.Code != 401 {
		t.Fatalf("anon: %d", r.Code)
	}
	_ = fmt.Sprint
}
