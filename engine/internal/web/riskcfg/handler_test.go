package riskcfg_test

import (
	"strings"
	"testing"

	"itablev2/engine/internal/web/contract"
	"itablev2/engine/internal/web/riskcfg"
	"itablev2/engine/internal/web/webtest"
)

const pw = "Correct-Horse-9"

// state là phản hồi {active, draft}.
type state struct {
	Active struct {
		Version   int
		UpdatedBy string `json:"updated_by"`
		Content   riskcfg.Content
	}
	Draft *struct {
		UpdatedBy string `json:"updated_by"`
		Content   riskcfg.Content
	}
}

// setup tạo env mẫu (đã có phiên bản 1) với viewer, operator, admin.
func setup(t *testing.T) (*webtest.Env, *webtest.Client, *webtest.Client, *webtest.Client) {
	e := webtest.NewSeeded(t)
	e.AddUser("vic", pw, "viewer", false)
	e.AddUser("opr", pw, "operator", false)
	e.AddUser("adm", pw, "admin", false)
	return e, e.Login("vic", pw), e.Login("opr", pw), e.Login("adm", pw)
}

// get đọc cấu hình hiện tại.
func get(t *testing.T, c *webtest.Client) (state, *webtest.Resp) {
	r := c.Do("GET", "/api/risk-config", nil)
	var s state
	r.JSON(t, &s)
	return s, r
}

// TestBootstrapFromYaml: bảng rỗng → tạo phiên bản 1 từ policy.v1.yaml với trọng số/mốc theo D-141.
func TestBootstrapFromYaml(t *testing.T) {
	e := webtest.New(t)
	e.AddUser("vic", pw, "viewer", false)
	c := e.Login("vic", pw)
	s, r := get(t, c)
	contract.AssertShape(t, "GET /api/risk-config", r.Body)
	w := s.Active.Content.Weights
	if r.Code != 200 || s.Active.Version != 1 || w.Critical != 20 || w.High != 10 || w.Medium != 6 || w.Low != 2 || w.Info != 1 {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	b := s.Active.Content.Bands
	if b.MediumMin != 20 || b.HighMin != 40 || b.CriticalMin != 70 || s.Draft != nil {
		t.Fatalf("%+v", s)
	}
	if !strings.HasPrefix(s.Active.Content.SensitivePorts, "22,23,3389") || !strings.Contains(s.Active.Content.SensitivePorts, "udp/161-162") {
		t.Fatalf("sensitive_ports: %s", s.Active.Content.SensitivePorts)
	}
	var n int
	var sha string
	_ = e.Pool.QueryRow(e.Ctx, `SELECT count(*), max(content_sha256) FROM risk_config_version`).Scan(&n, &sha)
	if n != 1 || len(sha) != 64 {
		t.Fatalf("%d %s", n, sha)
	}
}

// TestConvertRoundTrip: Content → body → Content giữ nguyên, và giữ khoá lạ của body gốc (vd udp, context_exceptions).
func TestConvertRoundTrip(t *testing.T) {
	base := []byte(`{"version":"1.0","sensitive_ports":{"tcp":[[22,22]],"udp":[[161,162]]},"policies":{"PUB-MGMT":{"enabled":true}},"context_exceptions":{"x":1}}`)
	c, err := riskcfg.FromBody(base, riskcfg.Info{})
	if err != nil {
		t.Fatal(err)
	}
	if c.SensitivePorts != "22,udp/161-162" {
		t.Fatalf("%q", c.SensitivePorts)
	}
	c.TunnelControlled = "10.8.0.0/24, tun0"
	c.Thresholds.MaxPortsPerSource = 200
	body, err := riskcfg.ToBody(c, base)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), `"context_exceptions"`) || !strings.Contains(string(body), `"enabled":true`) {
		t.Fatalf("mất khoá gốc: %s", body)
	}
	back, err := riskcfg.FromBody(body, riskcfg.Info{})
	if err != nil {
		t.Fatal(err)
	}
	if back.SensitivePorts != c.SensitivePorts || back.TunnelControlled != "10.8.0.0/24,tun0" || back.Thresholds.MaxPortsPerSource != 200 ||
		back.Weights != c.Weights || back.Bands != c.Bands {
		t.Fatalf("%+v vs %+v", back, c)
	}
}

// draftContent lấy nội dung hiện tại để chỉnh sửa làm nháp.
func draftContent(t *testing.T, c *webtest.Client) riskcfg.Content {
	s, _ := get(t, c)
	return s.Active.Content
}

// TestDraftInvalidRejected: severity lạ, cổng sai, mốc sai → 400 validation_error có field.
func TestDraftInvalidRejected(t *testing.T) {
	_, _, _, a := setup(t)
	c := draftContent(t, a)
	c.PolicySeverities[0].Severity = "Huge"
	r := a.Do("PUT", "/api/risk-config/draft", map[string]any{"content": c})
	var er struct{ Error struct{ Code, Field string } }
	r.JSON(t, &er)
	if r.Code != 400 || er.Error.Code != "validation_error" || er.Error.Field != "policy_severities[0].severity" {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	cases := map[string]func(*riskcfg.Content){
		"sensitive_ports":                 func(c *riskcfg.Content) { c.SensitivePorts = "abc" },
		"sensitive_ports ":                func(c *riskcfg.Content) { c.SensitivePorts = "70000" },
		"tunnel_controlled":               func(c *riskcfg.Content) { c.TunnelControlled = "999.1.1.1/8" },
		"thresholds.pub_wide_prefix":      func(c *riskcfg.Content) { c.Thresholds.PubWidePrefix = 40 },
		"thresholds.max_ports_per_source": func(c *riskcfg.Content) { c.Thresholds.MaxPortsPerSource = 0 },
		"weights.High":                    func(c *riskcfg.Content) { c.Weights.High = -1 },
		"bands":                           func(c *riskcfg.Content) { c.Bands.HighMin = 10 },
		"policy_severities[0].code":       func(c *riskcfg.Content) { c.PolicySeverities[0].Code = "bad code!" },
		"thresholds.stale_snapshot_hours": func(c *riskcfg.Content) { c.Thresholds.StaleSnapshotHours = -5 },
	}
	for field, mut := range cases {
		c := draftContent(t, a)
		mut(&c)
		r := a.Do("PUT", "/api/risk-config/draft", map[string]any{"content": c})
		r.JSON(t, &er)
		if r.Code != 400 || er.Error.Code != "validation_error" || er.Error.Field != strings.TrimSpace(field) {
			t.Fatalf("%s: %d %s", field, r.Code, r.Body)
		}
	}
}

// TestApplyBumpsVersion: nháp → áp dụng → phiên bản +1, bản cũ archived, đúng một active, nháp biến mất.
func TestApplyBumpsVersion(t *testing.T) {
	e, v, _, a := setup(t)
	c := draftContent(t, a)
	c.Thresholds.MaxPortsPerSource = 321
	c.TunnelControlled = "10.8.0.0/24"
	r := a.Do("PUT", "/api/risk-config/draft", map[string]any{"content": c})
	contract.AssertShape(t, "PUT /api/risk-config/draft", r.Body)
	var s state
	r.JSON(t, &s)
	if r.Code != 200 || s.Draft == nil || s.Draft.Content.Thresholds.MaxPortsPerSource != 321 || s.Active.Version != 1 {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	if got, _ := get(t, v); got.Draft != nil {
		t.Fatal("viewer không được thấy nháp chưa áp dụng")
	}
	r = a.Do("POST", "/api/risk-config/apply", nil)
	contract.AssertShape(t, "POST /api/risk-config/apply", r.Body)
	r.JSON(t, &s)
	if r.Code != 200 || s.Active.Version != 2 || s.Draft != nil || s.Active.Content.Thresholds.MaxPortsPerSource != 321 || s.Active.UpdatedBy != "adm" {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	var act, arch int
	var sha string
	_ = e.Pool.QueryRow(e.Ctx, `SELECT count(*) FILTER (WHERE status='active'), count(*) FILTER (WHERE status='archived') FROM risk_config_version`).Scan(&act, &arch)
	_ = e.Pool.QueryRow(e.Ctx, `SELECT content_sha256 FROM risk_config_version WHERE status='active'`).Scan(&sha)
	if act != 1 || arch != 1 || len(sha) != 64 {
		t.Fatalf("active=%d archived=%d sha=%s", act, arch, sha)
	}
	if len(e.AuditRows("save_risk_draft")) != 1 || len(e.AuditRows("apply_risk_config")) != 1 {
		t.Fatalf("%v", e.AuditRows(""))
	}
}

// TestApplyNoDraft409: không có nháp → 409 no_draft.
func TestApplyNoDraft409(t *testing.T) {
	_, _, _, a := setup(t)
	r := a.Do("POST", "/api/risk-config/apply", nil)
	if r.Code != 409 || r.ErrCode() != "no_draft" {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
}

// TestApplyDoesNotTouchCompletedBatches: áp dụng không đổi config_version_id đã ghi cho đợt completed.
func TestApplyDoesNotTouchCompletedBatches(t *testing.T) {
	e, _, _, a := setup(t)
	var before, after int
	_ = e.Pool.QueryRow(e.Ctx, `SELECT count(*) FROM batch_server_summary WHERE config_version_id=1`).Scan(&before)
	c := draftContent(t, a)
	c.Weights.Critical = 25
	a.Do("PUT", "/api/risk-config/draft", map[string]any{"content": c})
	if r := a.Do("POST", "/api/risk-config/apply", nil); r.Code != 200 {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	_ = e.Pool.QueryRow(e.Ctx, `SELECT count(*) FROM batch_server_summary WHERE config_version_id=1`).Scan(&after)
	if before == 0 || before != after {
		t.Fatalf("before=%d after=%d", before, after)
	}
}

// TestViewerReadOnly: viewer và operator xem được nhưng không sửa/áp dụng được.
func TestViewerReadOnly(t *testing.T) {
	_, v, o, a := setup(t)
	c := draftContent(t, a)
	for _, cl := range []*webtest.Client{v, o} {
		if r := cl.Do("GET", "/api/risk-config", nil); r.Code != 200 {
			t.Fatalf("xem: %d", r.Code)
		}
		if r := cl.Do("PUT", "/api/risk-config/draft", map[string]any{"content": c}); r.Code != 403 {
			t.Fatalf("PUT: %d", r.Code)
		}
		if r := cl.Do("POST", "/api/risk-config/apply", nil); r.Code != 403 {
			t.Fatalf("apply: %d", r.Code)
		}
	}
}

// TestToBody_PreservesUnknownKeys: virtual_ifaces và tunnel.ifaces/ranges (sửa bằng file) không bị mất khi Web lưu (D-249 H1).
func TestToBody_PreservesUnknownKeys(t *testing.T) {
	base := []byte(`{"version":"1.2","virtual_ifaces":["docker0"],"tunnel":{"ifaces":["wg*"],"ranges":["10.9.0.0/16"]},"thresholds":{"pub_wide_prefix":28}}`)
	c, err := riskcfg.FromBody(base, riskcfg.Info{})
	if err != nil {
		t.Fatal(err)
	}
	c.TunnelControlled = "tun0"
	body, err := riskcfg.ToBody(c, base)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"virtual_ifaces":["docker0"]`, `"ifaces":["wg*"]`, `"ranges":["10.9.0.0/16"]`, `"controlled"`} {
		if !strings.Contains(string(body), want) {
			t.Fatalf("thiếu %s trong %s", want, body)
		}
	}
}
