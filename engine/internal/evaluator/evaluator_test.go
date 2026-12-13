package evaluator

import (
	"testing"

	"itablev2/engine/internal/model"
	"itablev2/engine/internal/policy"
	"itablev2/engine/internal/policyconfig"
)

const cfgSchema = "../../../schemas/policy-config.v1.schema.json"

// fakePolicy là policy giả sinh finding cố định trên mọi rule accept.
type fakePolicy struct {
	code     string
	required []string
	severity string
	ran      *bool
}

func (f *fakePolicy) Code() string          { return f.code }
func (f *fakePolicy) Required() []string    { return f.required }
func (f *fakePolicy) OriginScope() []string { return nil }

// Evaluate sinh một finding cho mỗi rule trong input.
func (f *fakePolicy) Evaluate(ctx *policy.Context) []model.Finding {
	if f.ran != nil {
		*f.ran = true
	}
	var out []model.Finding
	for i := range ctx.In.Rulesets {
		for j := range ctx.In.Rulesets[i].Chains {
			ch := &ctx.In.Rulesets[i].Chains[j]
			for k := range ch.Rules {
				out = append(out, ctx.RuleFinding(f.code, f.severity, "full", ch, &ch.Rules[k], "fake", nil))
			}
		}
	}
	return out
}

// testCfg dựng cấu hình tối thiểu.
func testCfg(t *testing.T, body string) *policyconfig.Config {
	t.Helper()
	c, err := policyconfig.Validate([]byte(body), cfgSchema)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// mkRule dựng rule accept đơn giản.
func mkRule(pos int, fp string, occ int) model.Rule {
	r := model.Rule{Position: pos, Raw: "-A INPUT -j ACCEPT", OriginTag: "user", MatchPrecision: "exact",
		EffectiveMatch: "normal", Fingerprint: fp, Occurrence: occ}
	r.Match.UnmodeledMatches = []string{}
	r.Verdict.Kind = "accept"
	return r
}

// mkInput dựng input với một chain INPUT chứa các rule đã cho.
func mkInput(rules ...model.Rule) model.EngineInput {
	h, p, pol := "input", 0, "drop"
	return model.EngineInput{
		SchemaVersion: "engine-input/1.1", Server: model.Server{IP: "10.0.0.5"},
		SectionStatus: map[string]string{policy.SecRulesetIP: "ok", policy.SecRulesetIP6: "empty", policy.SecRoutes: "ok"},
		Rulesets: []model.Ruleset{{Chains: []model.Chain{{Family: "ip", Table: "filter", Name: "INPUT",
			Builtin: true, Hook: &h, Priority: &p, Policy: &pol, OriginTag: "user", Rules: rules}}}},
	}
}

func TestEvaluate_SkipsOnTruncated(t *testing.T) {
	in := mkInput(mkRule(1, "aaaaaaaaaaaaaaaa", 1))
	in.SectionStatus[policy.SecRoutes] = "truncated"
	ran := false
	pol := &fakePolicy{code: "FAKE-ONE", required: []string{policy.SecRoutes}, severity: "high", ran: &ran}
	res, err := EvaluateWith(in, testCfg(t, `{"version":"1.0"}`), "0.1.0", []policy.Policy{pol})
	if err != nil {
		t.Fatal(err)
	}
	if ran || len(res.Skipped) != 1 || res.Skipped[0].PolicyCode != "FAKE-ONE" ||
		res.Skipped[0].MissingSections[0].Code != policy.SecRoutes || res.Skipped[0].MissingSections[0].Status != "truncated" ||
		res.Skipped[0].Reason != "required_section_unavailable" {
		t.Fatalf("skipped sai: ran=%v %+v", ran, res.Skipped)
	}
}

func TestEvaluate_AbsentSectionSkips(t *testing.T) {
	in := mkInput(mkRule(1, "aaaaaaaaaaaaaaaa", 1))
	pol := &fakePolicy{code: "FAKE-ONE", required: []string{policy.SecListen}, severity: "high"}
	res, _ := EvaluateWith(in, testCfg(t, `{"version":"1.0"}`), "0.1.0", []policy.Policy{pol})
	if len(res.Skipped) != 1 || res.Skipped[0].MissingSections[0].Status != "absent" {
		t.Fatalf("thiếu khoá = absent: %+v", res.Skipped)
	}
}

func TestEvaluate_DisabledPolicyNotRun(t *testing.T) {
	ran := false
	pol := &fakePolicy{code: "FAKE-ONE", severity: "high", ran: &ran}
	cfg := testCfg(t, `{"version":"1.0","policies":{"FAKE-ONE":{"enabled":false}}}`)
	res, _ := EvaluateWith(mkInput(mkRule(1, "aaaaaaaaaaaaaaaa", 1)), cfg, "0.1.0", []policy.Policy{pol})
	if ran || len(res.Findings) != 0 || len(res.Skipped) != 0 {
		t.Fatal("policy tắt không được chạy, không vào skipped")
	}
}

func TestEvaluate_SortedOutput(t *testing.T) {
	in := mkInput(mkRule(1, "aaaaaaaaaaaaaaaa", 1), mkRule(2, "bbbbbbbbbbbbbbbb", 1), mkRule(3, "cccccccccccccccc", 1))
	res, _ := EvaluateWith(in, testCfg(t, `{"version":"1.0"}`), "0.1.0", []policy.Policy{&fakePolicy{code: "FAKE-ONE", severity: "low"}})
	for i := 1; i < len(res.Findings); i++ {
		if res.Findings[i-1].FindingKey > res.Findings[i].FindingKey {
			t.Fatal("findings phải sắp theo finding_key")
		}
	}
	if len(res.Findings) != 3 || res.SchemaVersion != "engine-result/1.0" || res.EngineVersion != "0.1.0" {
		t.Fatalf("kết quả sai: %+v", res)
	}
}

func TestEvaluate_PrimaryBySeverityThenOrder(t *testing.T) {
	in := mkInput(mkRule(1, "aaaaaaaaaaaaaaaa", 1))
	crit := &fakePolicy{code: "FAKE-CRIT", severity: "critical"}
	low := &fakePolicy{code: "FAKE-LOW", severity: "low"}
	res, _ := EvaluateWith(in, testCfg(t, `{"version":"1.0"}`), "0.1.0", []policy.Policy{low, crit})
	var pc, pl *model.Finding
	for i := range res.Findings {
		switch res.Findings[i].PolicyCode {
		case "FAKE-CRIT":
			pc = &res.Findings[i]
		case "FAKE-LOW":
			pl = &res.Findings[i]
		}
	}
	if !pc.Primary || pc.PrimaryKey != nil || pl.Primary || pl.PrimaryKey == nil || *pl.PrimaryKey != pc.FindingKey {
		t.Fatalf("primary sai: %+v / %+v", pc, pl)
	}
	// cùng severity: policy đứng trước theo thứ tự cấu hình (PUB-MGMT trước DUPLICATE) là chính.
	a := &fakePolicy{code: "DUPLICATE", severity: "high"}
	b := &fakePolicy{code: "PUB-MGMT", severity: "high"}
	res, _ = EvaluateWith(in, testCfg(t, `{"version":"1.0"}`), "0.1.0", []policy.Policy{a, b})
	for _, f := range res.Findings {
		if (f.PolicyCode == "PUB-MGMT") != f.Primary {
			t.Fatalf("PUB-MGMT phải là chính: %+v", f)
		}
	}
}

func TestEvaluate_DuplicateOnlyForOccurrenceGt1(t *testing.T) {
	in := mkInput(mkRule(1, "aaaaaaaaaaaaaaaa", 1), mkRule(2, "aaaaaaaaaaaaaaaa", 2), mkRule(3, "aaaaaaaaaaaaaaaa", 3))
	res, _ := EvaluateWith(in, testCfg(t, `{"version":"1.0"}`), "0.1.0", []policy.Policy{&fakePolicy{code: "FAKE-ONE", severity: "low"}})
	if len(res.Findings) != 1 || res.Findings[0].Subject.Rule.Occurrence != 1 {
		t.Fatalf("bản trùng chỉ nhận DUPLICATE: %+v", res.Findings)
	}
	ev := res.Findings[0].Evidence
	if len(ev) != 1 || ev[0].Kind != "count" {
		t.Fatalf("finding của rule gốc phải có evidence count: %+v", ev)
	}
	pos := ev[0].Data["positions"].([]int)
	if len(pos) != 2 || pos[0] != 2 || pos[1] != 3 {
		t.Fatalf("positions sai: %v", pos)
	}
}

func TestEvaluate_RegistryDuplicateAndHash(t *testing.T) {
	in := mkInput(mkRule(1, "aaaaaaaaaaaaaaaa", 1), mkRule(2, "aaaaaaaaaaaaaaaa", 2))
	cfg := testCfg(t, `{"version":"1.0"}`)
	res, err := Evaluate(in, cfg, "0.1.0")
	if err != nil {
		t.Fatal(err)
	}
	if res.PolicySetVersion != cfg.SHA256 || len(res.InputHash) != 64 || res.ServerIP != "10.0.0.5" {
		t.Fatalf("metadata sai: %+v", res)
	}
	n := 0
	for _, f := range res.Findings {
		if f.PolicyCode == "DUPLICATE" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("want 1 DUPLICATE, got %d", n)
	}
}

// skipPolicy là policy giả cài Skipper.
type skipPolicy struct {
	fakePolicy
	miss []model.MissingSection
}

// SkipReason trả các section thiếu cấu hình sẵn.
func (s *skipPolicy) SkipReason(*policy.Context) []model.MissingSection { return s.miss }

func TestEvaluate_SkipperSkipsPolicy(t *testing.T) {
	ran := false
	cfg := testCfg(t, `{"version":"1.0"}`)
	p := &skipPolicy{fakePolicy: fakePolicy{code: "DUPLICATE", severity: "low", ran: &ran},
		miss: []model.MissingSection{{Code: "PERSISTENT_IPTABLES", Status: "absent"}}}
	res, err := EvaluateWith(mkInput(mkRule(1, "aaaaaaaaaaaaaaaa", 1)), cfg, "0.1.0", []policy.Policy{p})
	if err != nil {
		t.Fatal(err)
	}
	if ran || len(res.Findings) != 0 || len(res.Skipped) != 1 || res.Skipped[0].MissingSections[0].Code != "PERSISTENT_IPTABLES" {
		t.Fatalf("ran=%v %+v", ran, res)
	}
	p.miss = nil
	if res, _ = EvaluateWith(mkInput(mkRule(1, "aaaaaaaaaaaaaaaa", 1)), cfg, "0.1.0", []policy.Policy{p}); !ran || len(res.Findings) == 0 {
		t.Fatal("Skipper rỗng phải chạy policy")
	}
}
