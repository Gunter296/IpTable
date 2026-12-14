package policy

import (
	"testing"

	"itablev2/engine/internal/model"
)

// aggOf chạy toàn bộ policy của Registry (như evaluator), nạp RuleFindings rồi chạy gộp ngang.
func aggOf(t *testing.T, rules ...model.Rule) []model.Finding {
	t.Helper()
	ctx := newCtx(t, model.Context{}, inputChain(rules...))
	var fs []model.Finding
	for _, p := range Registry() {
		fs = append(fs, p.Evaluate(ctx)...)
	}
	ctx.SetRuleFindings(fs)
	return (&AggregateExposure{}).Evaluate(ctx)
}

// slash24s dựng một rule ACCEPT tcp dport lo-hi cho mỗi nguồn.
func srcRules(lo, hi int, srcs ...string) []model.Rule {
	var rs []model.Rule
	for i, s := range srcs {
		rs = append(rs, accPorts(i+1, s, lo, hi))
	}
	return rs
}

// byRef trả finding theo ref_name.
func byRef(fs []model.Finding, ref string) *model.Finding {
	for i := range fs {
		if fs[i].Subject.RefName != nil && *fs[i].Subject.RefName == ref {
			return &fs[i]
		}
	}
	return nil
}

func TestAgg_FourSlash24MakeSlash22Broad(t *testing.T) {
	f := mustOne(t, aggOf(t, srcRules(80, 80, "10.0.0.0/24", "10.0.1.0/24", "10.0.2.0/24", "10.0.3.0/24")...))
	if f.PolicyCode != "BROAD" || f.Severity != "medium" || f.Subject.Scope != "exposure" || *f.Subject.RefName != "10.0.0.0/22" {
		t.Fatalf("%+v", f)
	}
}

func TestAgg_TwoSlash16AlreadyBroadNoFinding(t *testing.T) {
	if fs := aggOf(t, srcRules(80, 80, "10.0.0.0/16", "10.1.0.0/16")...); len(fs) != 0 {
		t.Fatalf("/15 trùng mã và severity với rule: %+v", fs)
	}
}

func TestAgg_FourSlash26NotWiderThanSlash24(t *testing.T) {
	if fs := aggOf(t, srcRules(22, 22, "10.0.0.0/26", "10.0.0.64/26", "10.0.0.128/26", "10.0.0.192/26")...); len(fs) != 0 {
		t.Fatalf("%+v", fs)
	}
}

// Theo D-259: BROAD-MGMT tính cho mọi nguồn private nên khối gộp trùng mã/severity với rule, không sinh finding gộp.
func TestAgg_EightSlash26BroadMgmtAlreadyPerRule(t *testing.T) {
	fs := aggOf(t, srcRules(22, 22, "10.0.0.0/26", "10.0.0.64/26", "10.0.0.128/26", "10.0.0.192/26",
		"10.0.1.0/26", "10.0.1.64/26", "10.0.1.128/26", "10.0.1.192/26")...)
	if len(fs) != 0 {
		t.Fatalf("%+v", fs)
	}
}

func TestAgg_PublicFourSlash30Slash28Suppressed_Slash27PubWide(t *testing.T) {
	four := []string{"203.0.113.0/30", "203.0.113.4/30", "203.0.113.8/30", "203.0.113.12/30"}
	if fs := aggOf(t, srcRules(80, 80, four...)...); len(fs) != 0 {
		t.Fatalf("/28 là PUB-SVC trùng mã: %+v", fs)
	}
	eight := append(four, "203.0.113.16/30", "203.0.113.20/30", "203.0.113.24/30", "203.0.113.28/30")
	f := mustOne(t, aggOf(t, srcRules(80, 80, eight...)...))
	if f.PolicyCode != "PUB-WIDE" || f.Severity != "high" || *f.Subject.RefName != "203.0.113.0/27" {
		t.Fatalf("%+v", f)
	}
}

func TestAgg_SingleRuleBlockDropped(t *testing.T) {
	if fs := aggOf(t, accPorts(1, "10.0.0.0/22", 80, 80)); len(fs) != 0 {
		t.Fatalf("%+v", fs)
	}
}

func TestAgg_ConsecutivePortsMergedOneFinding(t *testing.T) {
	f := mustOne(t, aggOf(t, srcRules(80, 82, "10.0.0.0/24", "10.0.1.0/24", "10.0.2.0/24", "10.0.3.0/24")...))
	if f.Subject.Proto == nil || *f.Subject.Proto != "tcp" || f.SubjectKey != "ip|tcp|80-82|10.0.0.0/22" {
		t.Fatalf("%+v", f)
	}
}

func TestAgg_ShadowedRuleNotMerged(t *testing.T) {
	drop := rule(1, "drop", proto("tcp"), src("10.0.3.0/24"), dport(80, 80))
	drop.Fingerprint = "dr"
	rs := append([]model.Rule{drop}, srcRules(80, 80, "10.0.0.0/24", "10.0.1.0/24", "10.0.2.0/24", "10.0.3.0/24")...)
	for i := range rs {
		rs[i].Position = i + 1
	}
	fs := aggOf(t, rs...)
	if byRef(fs, "10.0.0.0/22") != nil || byRef(fs, "10.0.0.0/23") == nil {
		t.Fatalf("rule bị che không được gộp: %+v", fs)
	}
}

func TestAgg_IpsetNotMerged(t *testing.T) {
	set := func(n string) ropt { return func(r *model.Rule) { r.Match.SrcSet = &n } }
	a, b := accPorts(1, "", 80, 80, set("s1")), accPorts(2, "", 80, 80, set("s2"))
	if fs := aggOf(t, a, b); len(fs) != 0 {
		t.Fatalf("%+v", fs)
	}
}

func TestAgg_ReachAware(t *testing.T) {
	if !(&AggregateExposure{}).DependsOnReach("exposure") {
		t.Fatal("phải ReachAware")
	}
}
