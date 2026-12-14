package host_test

import (
	"encoding/json"
	"strings"
	"testing"

	"itablev2/engine/internal/web/contract"
	"itablev2/engine/internal/web/host"
	"itablev2/engine/internal/web/webtest"
)

const pw = "Correct-Horse-9"

// setup tạo env có dữ liệu mẫu, viewer vic, operator opa và seed một khoá SSH cho web-a.
func setup(t *testing.T) (*webtest.Env, *webtest.Client, *webtest.Client) {
	e := webtest.NewSeeded(t)
	e.AddUser("vic", pw, "viewer", false)
	e.AddUser("opa", pw, "operator", false)
	if _, err := e.Pool.Exec(e.Ctx, `INSERT INTO ssh_key(server_id,valid_from,section_code,"user",file,fingerprint,key_type)
		VALUES (4,'2026-11-01','SSH_KEYS','root','/root/.ssh/authorized_keys','AAAAB3NzaC1yc2EAAAADAQABAAABgQC0secret','ssh-rsa')`); err != nil {
		t.Fatal(err)
	}
	return e, e.Login("vic", pw), e.Login("opa", pw)
}

// TestMask kiểm tra che 8 ký tự đầu + "…".
func TestMask(t *testing.T) {
	if got := host.Mask("AAAAB3NzaC1yc2E"); got != "AAAAB3Nz…" {
		t.Fatal(got)
	}
	if got := host.Mask("abc"); got != "abc…" {
		t.Fatal(got)
	}
}

// TestHostsDefaultPageSize10: mặc định 10/trang, lọc band/group/q/data.
func TestHostsDefaultPageSize10(t *testing.T) {
	_, c, _ := setup(t)
	r := c.Do("GET", "/api/hosts", nil)
	contract.AssertShape(t, "GET /api/hosts", r.Body)
	var p struct {
		Items    []map[string]any
		Total    int
		PageSize int `json:"page_size"`
	}
	r.JSON(t, &p)
	if p.PageSize != 10 || p.Total != 4 || len(p.Items) != 4 {
		t.Fatalf("%+v", p)
	}
	var abs map[string]any
	for _, it := range p.Items {
		if it["host"] == "app-b" {
			abs = it
		}
	}
	if abs == nil || abs["data"] != "absent" || !strings.HasSuffix(abs["snapshot_at"].(string), "(vắng đợt này)") {
		t.Fatalf("app-b: %v", abs)
	}
	for q, want := range map[string]int{"?data=partial": 1, "?data=absent": 1, "?group=web": 2, "?q=db-c": 1, "?q=10.9.0.1": 4, "?band=Low": 3, "?band=High": 1} {
		var pp struct{ Total int }
		c.Do("GET", "/api/hosts"+q, nil).JSON(t, &pp)
		if pp.Total != want {
			t.Errorf("%s: %d, cần %d", q, pp.Total, want)
		}
	}
}

// TestHostObject kiểm tra host web-a: nhãn, số rule, severity đếm, hợp đồng.
func TestHostObject(t *testing.T) {
	_, c, _ := setup(t)
	r := c.Do("GET", "/api/hosts/web-a", nil)
	contract.AssertShape(t, "GET /api/hosts/{h}", r.Body)
	var h struct {
		Rules, Critical, High, Med, Score int
		Labels                            []string
	}
	r.JSON(t, &h)
	if h.Rules != 8 || h.Critical != 1 || h.High != 1 || h.Med != 1 || len(h.Labels) != 2 || h.Score <= 0 {
		t.Fatalf("%+v", h)
	}
	if r := c.Do("GET", "/api/hosts/10.9.0.11", nil); r.Code != 200 {
		t.Fatal("tìm theo IP")
	}
	if r := c.Do("GET", "/api/hosts/nope", nil); r.Code != 404 || r.ErrCode() != "not_found" {
		t.Fatal(r.Code)
	}
}

// TestAccessTabMasked: mọi vai trò nhận fingerprint đã che; hàng có cột ẩn khoá.
func TestAccessTabMasked(t *testing.T) {
	_, v, o := setup(t)
	for _, c := range []*webtest.Client{v, o} {
		r := c.Do("GET", "/api/hosts/web-a/tab/access?batch=B-20261201", nil)
		contract.AssertShape(t, "GET /api/hosts/{h}/tab/{tab}", r.Body)
		if strings.Contains(string(r.Body), "0secret") {
			t.Fatal("lộ secret: " + string(r.Body))
		}
		var p struct {
			Blocks []struct {
				Table string
				Rows  [][]string
			}
		}
		r.JSON(t, &p)
		var found bool
		for _, b := range p.Blocks {
			if b.Table == "access_secrets" && len(b.Rows) == 1 && b.Rows[0][2] == "AAAAB3Nz…" && b.Rows[0][3] == "ssh_key:1" {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s", r.Body)
		}
	}
}

// TestRevealOperatorOnly: viewer → 403 + audit denied; operator → giá trị đầy đủ + audit ok; sai host → 404.
func TestRevealOperatorOnly(t *testing.T) {
	e, v, o := setup(t)
	body := map[string]string{"table": "access_secrets", "key": "ssh_key:1"}
	if r := v.Do("POST", "/api/hosts/web-a/reveal", body); r.Code != 403 || r.ErrCode() != "forbidden" {
		t.Fatalf("%d", r.Code)
	}
	r := o.Do("POST", "/api/hosts/web-a/reveal", body)
	contract.AssertShape(t, "POST /api/hosts/{h}/reveal", r.Body)
	var out struct{ Value string }
	r.JSON(t, &out)
	if r.Code != 200 || !strings.HasSuffix(out.Value, "secret") {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	rows := e.AuditRows("reveal_secret")
	if len(rows) != 2 || rows[0]["result"] != "denied" || rows[1]["result"] != "ok" || rows[1]["object"] != "host:web-a/ssh_key:1" {
		t.Fatalf("%v", rows)
	}
	// IDOR: khoá của host khác không đọc được qua host này
	if r := o.Do("POST", "/api/hosts/db-c/reveal", body); r.Code != 404 {
		t.Fatalf("IDOR: %d", r.Code)
	}
	if r := o.Do("POST", "/api/hosts/web-a/reveal", map[string]string{"table": "x", "key": "ssh_key:1; DROP"}); r.Code != 400 {
		t.Fatalf("khoá sai: %d", r.Code)
	}
}

// TestTabReadsSnapshotOfBatch: tab rules đọc snapshot của đợt chọn.
func TestTabReadsSnapshotOfBatch(t *testing.T) {
	_, c, _ := setup(t)
	count := func(batch string) int {
		var p struct{ Rules []map[string]any }
		r := c.Do("GET", "/api/hosts/web-a/tab/rules?batch="+batch, nil)
		r.JSON(t, &p)
		return len(p.Rules)
	}
	if a, b := count("B-20261201"), count("B-20261208"); a != 11 || b != 8 {
		t.Fatalf("12-01=%d 12-08=%d", a, b)
	}
	r := c.Do("GET", "/api/hosts/web-a/tab/rules", nil)
	contract.AssertShape(t, "GET /api/hosts/{h}/tab/{tab}", []byte(`{"blocks":[{"title":"t","columns":["a"],"rows":[["x","k"]]}]}`))
	var p struct {
		Rules []struct{ FP, Severity, Policy string }
	}
	r.JSON(t, &p)
	var sawPub bool
	for _, x := range p.Rules {
		if x.FP == "5eed00000000a001" && x.Policy == "PUB-SVC" && x.Severity == "Medium" {
			sawPub = true
		}
	}
	if !sawPub {
		t.Fatalf("thiếu severity trên rule: %s", r.Body)
	}
}

// TestAllTabsRespond: mọi tab hợp lệ trả 200 và đúng dạng; tab lạ 404.
func TestAllTabsRespond(t *testing.T) {
	_, c, _ := setup(t)
	for _, tab := range []string{"overview", "rules", "network", "services", "containers", "access", "persistence", "snapshots", "parselog"} {
		r := c.Do("GET", "/api/hosts/web-a/tab/"+tab, nil)
		if r.Code != 200 {
			t.Errorf("%s: %d %s", tab, r.Code, r.Body)
		}
		var m map[string]json.RawMessage
		r.JSON(t, &m)
		if _, ok := m["blocks"]; !ok && tab != "rules" {
			t.Errorf("%s thiếu blocks", tab)
		}
	}
	if r := c.Do("GET", "/api/hosts/web-a/tab/evil", nil); r.Code != 404 {
		t.Error("tab lạ")
	}
}

// TestDiffRulePositionOnly: rule cùng fingerprint chỉ đổi vị trí → '~' kind position; nhóm không đổi vẫn có 0.
func TestDiffRulePositionOnly(t *testing.T) {
	_, c, _ := setup(t)
	r := c.Do("GET", "/api/hosts/web-a/diff", nil)
	contract.AssertShape(t, "GET /api/hosts/{h}/diff", r.Body)
	var d struct {
		From, To string
		Summary  map[string]map[string]int
		Groups   []struct {
			Name  string
			Items []struct{ Op, Key, Kind string }
		}
	}
	r.JSON(t, &d)
	if d.From != "S-20261201-01" || d.To != "S-20261208-01" {
		t.Fatalf("%s → %s", d.From, d.To)
	}
	for _, g := range host.GroupNames {
		if _, ok := d.Summary[g]; !ok {
			t.Errorf("thiếu nhóm %s", g)
		}
	}
	var pos, plus, minus int
	for _, g := range d.Groups {
		if g.Name != "Rules" {
			continue
		}
		for _, it := range g.Items {
			switch {
			case it.Op == "~" && it.Kind == "position":
				pos++
			case it.Op == "+":
				plus++
			case it.Op == "-":
				minus++
			}
		}
	}
	// f554 2→1 và 133a 1→2 (chỉ đổi vị trí); +8443; -714b, -FORWARD docker, -2 rule nat
	if pos != 2 || plus != 1 || minus != 4 {
		t.Fatalf("pos=%d plus=%d minus=%d: %s", pos, plus, minus, r.Body)
	}
	if d.Summary["Findings"]["added"] != 1 || d.Summary["Findings"]["removed"] != 1 {
		t.Fatalf("findings: %v", d.Summary["Findings"])
	}
}

// TestSnapshotsTab: tab snapshots liệt kê snapshot với mã S-YYYYMMDD-NN.
func TestSnapshotsTab(t *testing.T) {
	_, c, _ := setup(t)
	r := c.Do("GET", "/api/hosts/web-a/tab/snapshots", nil)
	if !strings.Contains(string(r.Body), "S-20261208-01") || !strings.Contains(string(r.Body), "S-20261201-01") {
		t.Fatalf("%s", r.Body)
	}
}

// TestEveryTabAnswers: mọi tab (mỗi bảng inventory một tab) trả 200, đúng dạng; Tổng quan có đúng 2 khối như prototype.
func TestEveryTabAnswers(t *testing.T) {
	_, v, _ := setup(t)
	for _, tab := range []string{"overview", "sysctl", "fwbackend", "sshd", "interfaces", "routes", "iprules", "listen", "flows",
		"units", "packages", "docker", "exposure", "persistence", "cron", "processes", "logins", "recentfiles",
		"users", "groups", "sudo", "pam", "vrrp", "hostitems", "ssh_keys", "network", "services", "containers", "access"} {
		r := v.Do("GET", "/api/hosts/web-a/tab/"+tab+"?batch=B-20261208", nil)
		if r.Code != 200 {
			t.Fatalf("%s: %d %s", tab, r.Code, r.Body)
		}
		contract.AssertShape(t, "GET /api/hosts/{h}/tab/{tab}", r.Body)
	}
	var p struct{ Blocks []struct{ Title string } }
	v.Do("GET", "/api/hosts/web-a/tab/overview?batch=B-20261208", nil).JSON(t, &p)
	if len(p.Blocks) != 2 || p.Blocks[0].Title != "Findings đang mở trên host" || p.Blocks[1].Title != "Thông tin hệ thống & Kernel" {
		t.Fatalf("%+v", p)
	}
}
