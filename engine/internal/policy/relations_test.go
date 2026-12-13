package policy_test

import (
	"testing"

	"itablev2/engine/internal/evaluator"
	"itablev2/engine/internal/model"
	"itablev2/engine/internal/policy"
	. "itablev2/engine/internal/policy/rrtest"
	"itablev2/engine/internal/policyconfig"
)

// evalRR chạy Evaluate trên ruleset ip dựng bằng rrtest và trả finding của ba mã quan hệ.
func evalRR(t *testing.T, status string, chains ...ChainSpec) ([]model.Finding, model.EngineResult) {
	t.Helper()
	cfg, err := policyconfig.Load("../../../config/policy.v1.yaml", "../../../schemas/policy-config.v1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	in := model.EngineInput{
		Server:        model.Server{IP: "192.0.2.10"},
		SectionStatus: map[string]string{policy.SecRulesetIP: status},
		Rulesets:      RS("ip", chains...),
	}
	res, err := evaluator.Evaluate(in, cfg, evaluator.EngineVersion)
	if err != nil {
		t.Fatal(err)
	}
	var out []model.Finding
	for _, f := range res.Findings {
		switch f.PolicyCode {
		case "SHADOWED", "REDUNDANT", "DEAD-AFTER-DROP":
			out = append(out, f)
		}
	}
	return out, res
}

// only kiểm có đúng một finding mã code và trả về nó.
func only(t *testing.T, fs []model.Finding, code string) model.Finding {
	t.Helper()
	var got []model.Finding
	for _, f := range fs {
		if f.PolicyCode == code {
			got = append(got, f)
		}
	}
	if len(got) != 1 {
		t.Fatalf("cần đúng 1 finding %s, có %d (tổng %d)", code, len(got), len(fs))
	}
	return got[0]
}

func input(rules ...RuleSpec) ChainSpec {
	return Base("filter", "INPUT", "input", 0, "accept", rules...)
}

func TestShadowed_AcceptByDrop_Medium(t *testing.T) {
	fs, _ := evalRR(t, "ok", input(R("drop", Src("10.0.0.0/8")), R("accept", Src("10.1.0.0/16"), Proto("tcp"), Dport(22, 22))))
	f := only(t, fs, "SHADOWED")
	if f.Severity != "medium" || f.Subject.Scope != "rule" || f.Subject.Rule.Position != 2 {
		t.Fatalf("%+v", f)
	}
}

func TestShadowed_DropByAccept_High(t *testing.T) {
	fs, _ := evalRR(t, "ok", input(R("accept", Src("10.0.0.0/8")), R("drop", Src("10.1.0.0/16"))))
	if f := only(t, fs, "SHADOWED"); f.Severity != "high" {
		t.Fatalf("%+v", f)
	}
}

func TestRedundant_AcceptByAccept_Low(t *testing.T) {
	fs, _ := evalRR(t, "ok", input(R("accept", Src("10.0.0.0/8")), R("accept", Src("10.1.0.0/16"))))
	f := only(t, fs, "REDUNDANT")
	if f.Severity != "low" || f.Subject.Scope != "rule" {
		t.Fatalf("%+v", f)
	}
}

func TestDeadAfterDrop_CatchAll(t *testing.T) {
	fs, _ := evalRR(t, "ok", input(R("drop"), R("accept", Proto("tcp"), Dport(80, 80))))
	f := only(t, fs, "DEAD-AFTER-DROP")
	if f.Severity != "medium" || f.Subject.Rule.Position != 2 {
		t.Fatalf("%+v", f)
	}
	if len(f.Evidence) != 1 || f.Evidence[0].Role == nil || *f.Evidence[0].Role != "catch_all_drop" {
		t.Fatalf("%+v", f.Evidence)
	}
}

func TestDeadAfterDrop_ConditionalNot(t *testing.T) {
	fs, _ := evalRR(t, "ok", input(R("drop", InIf("eth9")), R("accept", Proto("tcp"), Dport(80, 80))))
	for _, f := range fs {
		if f.PolicyCode == "DEAD-AFTER-DROP" {
			t.Fatalf("không được báo: %+v", f)
		}
	}
}

func TestRedundantChain_NoRuleFindingsInside(t *testing.T) {
	fs, _ := evalRR(t, "ok", input(R("accept")),
		User("filter", "OLD", R("accept", Src("10.0.0.0/8")), R("drop"), R("accept", Src("10.1.0.0/16"))))
	if len(fs) != 1 {
		t.Fatalf("cần đúng 1 finding, có %d: %+v", len(fs), fs)
	}
	f := fs[0]
	if f.PolicyCode != "REDUNDANT" || f.Subject.Scope != "chain" || *f.Subject.Chain != "OLD" {
		t.Fatalf("%+v", f)
	}
	if f.Evidence[0].Role == nil || *f.Evidence[0].Role != "chain_unreached" {
		t.Fatalf("%+v", f.Evidence)
	}
}

func TestJumpCovered_NotShadowed(t *testing.T) {
	fs, _ := evalRR(t, "ok", input(R("accept", Src("10.0.0.0/8")), R("jump", Src("10.1.0.0/16"), Target("USR"))),
		User("filter", "USR", R("drop")))
	for _, f := range fs {
		if f.PolicyCode == "SHADOWED" {
			t.Fatalf("jump bị che không được là SHADOWED: %+v", f)
		}
	}
	if len(fs) == 0 {
		t.Fatal("jump bị che phải có finding REDUNDANT")
	}
}

func TestShadowed_ReturnPartial(t *testing.T) {
	fs, _ := evalRR(t, "ok", input(R("drop", Src("10.0.0.0/8")), R("accept", Src("10.1.0.0/16"))))
	if f := only(t, fs, "SHADOWED"); f.Confidence != "full" {
		t.Fatalf("không có return thì full: %+v", f)
	}
	fs, _ = evalRR(t, "ok", input(R("jump", Target("U"))),
		User("filter", "U", R("return", Src("10.0.0.0/9")), R("drop", Src("10.128.0.0/9")), R("accept", Src("10.0.0.0/8"))))
	if f := only(t, fs, "SHADOWED"); f.Confidence != "partial" {
		t.Fatalf("có return phải partial: %+v", f)
	}
}

func TestShadowed_EvidenceRoles(t *testing.T) {
	fs, _ := evalRR(t, "ok", input(
		R("drop", Src("10.0.0.0/9")), R("accept", Src("192.0.2.0/24")),
		R("drop", Src("10.128.0.0/9")), R("accept", Src("10.0.0.0/8"))))
	f := only(t, fs, "SHADOWED")
	var roles []string
	for _, e := range f.Evidence {
		if e.Rule == nil {
			continue
		}
		roles = append(roles, *e.Role+":"+string(rune('0'+e.Rule.Position)))
	}
	if len(roles) != 2 || roles[0] != "primary_cover:1" || roles[1] != "covered_by:3" {
		t.Fatalf("%v", roles)
	}
}

func TestRelations_FindingKeyStableOnInsert(t *testing.T) {
	a, _ := evalRR(t, "ok", input(R("drop", Src("10.0.0.0/8")), R("accept", Src("10.1.0.0/16"))))
	b, _ := evalRR(t, "ok", input(R("accept", Src("172.16.0.0/12")), R("drop", Src("10.0.0.0/8")), R("accept", Src("10.1.0.0/16"))))
	if only(t, a, "SHADOWED").FindingKey != only(t, b, "SHADOWED").FindingKey {
		t.Fatal("finding_key đổi khi chèn rule đầu chain")
	}
}

func TestRelations_SkippedOnTruncated(t *testing.T) {
	fs, res := evalRR(t, "truncated", input(R("drop"), R("accept")))
	if len(fs) != 0 {
		t.Fatalf("%+v", fs)
	}
	got := map[string]bool{}
	for _, s := range res.Skipped {
		got[s.PolicyCode] = true
	}
	if !got["SHADOWED"] || !got["REDUNDANT"] || !got["DEAD-AFTER-DROP"] {
		t.Fatalf("%+v", res.Skipped)
	}
}

func TestReachAware(t *testing.T) {
	r := &policy.Redundant{}
	if r.DependsOnReach("chain") || !r.DependsOnReach("rule") {
		t.Fatal("REDUNDANT: chain=false, rule=true")
	}
	if !(&policy.Shadowed{}).DependsOnReach("rule") || !(&policy.DeadAfterDrop{}).DependsOnReach("rule") {
		t.Fatal("SHADOWED/DEAD-AFTER-DROP phải true")
	}
}
