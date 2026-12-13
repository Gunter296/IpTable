package policy

import (
	"fmt"
	"testing"
	"time"

	"itablev2/engine/internal/model"
)

// driftCtx dựng ctx có runtime (newCtx) và persistent cho trước, section persistent ở trạng thái status.
func driftCtx(t *testing.T, status string, runtime []model.Chain, persistent ...model.Chain) *Context {
	t.Helper()
	ctx := newCtx(t, model.Context{}, runtime...)
	ctx.In.SectionStatus[SecPersistentIPT] = status
	if len(persistent) > 0 {
		ctx.In.PersistentRulesets = []model.Ruleset{{Source: model.Source{Origin: "persistent", SectionCode: SecPersistentIPT}, Chains: persistent}}
	}
	return ctx
}

// inp dựng chain INPUT ip với policy và rule.
func inp(pol string, rules ...model.Rule) model.Chain {
	return baseChain("ip", "filter", "INPUT", "input", pol, rules...)
}

func TestDrift_AddedRuleLow(t *testing.T) {
	a, b := rule(1, "accept", proto("tcp"), dport(80, 80)), rule(2, "accept", proto("tcp"), dport(443, 443))
	ctx := driftCtx(t, "ok", []model.Chain{inp("drop", a, b)}, inp("drop", a))
	f := mustOne(t, (&Drift{}).Evaluate(ctx))
	if f.PolicyCode != "DRIFT" || f.Severity != "low" || f.Subject.Scope != "chain" || f.SubjectKey != "ip|filter|INPUT" {
		t.Fatalf("%+v", f)
	}
	if f.Evidence[0].Kind != "related_rule" || *f.Evidence[0].Role != "added" {
		t.Fatalf("evidence: %+v", f.Evidence)
	}
}

func TestDrift_MissingRuleLow(t *testing.T) {
	a, b := rule(1, "accept", dport(80, 80)), rule(2, "accept", dport(443, 443))
	ctx := driftCtx(t, "ok", []model.Chain{inp("drop", a)}, inp("drop", a, b))
	f := mustOne(t, (&Drift{}).Evaluate(ctx))
	if *f.Evidence[0].Role != "missing" || f.Severity != "low" {
		t.Fatalf("%+v", f)
	}
}

func TestDrift_PolicyLooserMedium(t *testing.T) {
	ctx := driftCtx(t, "ok", []model.Chain{inp("drop")}, inp("accept"))
	if f := mustOne(t, (&Drift{}).Evaluate(ctx)); f.Severity != "medium" {
		t.Fatalf("%+v", f)
	}
}

func TestDrift_PolicyTighterLow(t *testing.T) {
	ctx := driftCtx(t, "ok", []model.Chain{inp("accept")}, inp("drop"))
	if f := mustOne(t, (&Drift{}).Evaluate(ctx)); f.Severity != "low" {
		t.Fatalf("%+v", f)
	}
}

func TestDrift_HarmlessSwapNoFinding(t *testing.T) {
	a, b := rule(1, "accept", proto("tcp"), dport(80, 80)), rule(2, "accept", proto("tcp"), dport(443, 443))
	ctx := driftCtx(t, "ok", []model.Chain{inp("drop", b, a)}, inp("drop", a, b))
	if fs := (&Drift{}).Evaluate(ctx); len(fs) != 0 {
		t.Fatalf("đổi chỗ vô hại không được báo: %+v", fs)
	}
}

func TestDrift_MeaningfulSwapLow(t *testing.T) {
	a, b := rule(1, "accept", src("10.0.0.0/8")), rule(2, "drop", src("10.1.0.0/16"))
	ctx := driftCtx(t, "ok", []model.Chain{inp("drop", b, a)}, inp("drop", a, b))
	f := mustOne(t, (&Drift{}).Evaluate(ctx))
	if f.Severity != "low" || *f.Evidence[0].Role != "swapped_meaningful" {
		t.Fatalf("%+v", f)
	}
}

func TestDrift_DisjointSwapNoFinding(t *testing.T) {
	a, b := rule(1, "accept", src("10.0.0.0/8")), rule(2, "drop", src("192.168.0.0/16"))
	ctx := driftCtx(t, "ok", []model.Chain{inp("drop", b, a)}, inp("drop", a, b))
	if fs := (&Drift{}).Evaluate(ctx); len(fs) != 0 {
		t.Fatalf("%+v", fs)
	}
}

func TestDrift_OverApproxSwapReports(t *testing.T) {
	a, b := rule(1, "accept", src("10.0.0.0/8"), overApprox()), rule(2, "drop", src("192.168.0.0/16"))
	ctx := driftCtx(t, "ok", []model.Chain{inp("drop", b, a)}, inp("drop", a, b))
	mustOne(t, (&Drift{}).Evaluate(ctx))
}

func TestDrift_HarmlessSwapShownWhenOtherDrift(t *testing.T) {
	a, b, c := rule(1, "accept", dport(80, 80)), rule(2, "accept", dport(443, 443)), rule(3, "accept", dport(22, 22))
	ctx := driftCtx(t, "ok", []model.Chain{inp("drop", b, a, c)}, inp("drop", a, b))
	f := mustOne(t, (&Drift{}).Evaluate(ctx))
	roles := map[string]bool{}
	for _, e := range f.Evidence {
		if e.Role != nil {
			roles[*e.Role] = true
		}
	}
	if !roles["added"] || !roles["swapped_harmless"] {
		t.Fatalf("roles %v", roles)
	}
}

func TestDrift_PersistentNotAvailableSkipped(t *testing.T) {
	ctx := driftCtx(t, "not_available", []model.Chain{inp("drop", rule(1, "accept"))})
	miss := (&Drift{}).SkipReason(ctx)
	if len(miss) == 0 {
		t.Fatal("persistent not_available phải skipped")
	}
	ctx.In.SectionStatus[SecPersistentNFT] = "ok"
	if miss := (&Drift{}).SkipReason(ctx); len(miss) != 0 {
		t.Fatalf("một trong hai persistent ok thì dùng được: %v", miss)
	}
}

func TestDrift_PersistentEmptyReportsNoSavedConfig(t *testing.T) {
	ctx := driftCtx(t, "empty", []model.Chain{inp("drop", rule(1, "accept", dport(80, 80)))})
	f := mustOne(t, (&Drift{}).Evaluate(ctx))
	found := false
	for _, e := range f.Evidence {
		found = found || e.Detail == "không có cấu hình lưu"
	}
	if !found {
		t.Fatalf("%+v", f.Evidence)
	}
}

func TestDrift_DockerChainIgnored(t *testing.T) {
	dk := userChain("ip", "filter", "DOCKER", rule(1, "accept"))
	dk.OriginTag = "docker"
	ctx := driftCtx(t, "ok", []model.Chain{inp("drop"), dk}, inp("drop"))
	if fs := (&Drift{}).Evaluate(ctx); len(fs) != 0 {
		t.Fatalf("%+v", fs)
	}
}

func TestDrift_ChainOnlyOnOneSide(t *testing.T) {
	ctx := driftCtx(t, "ok", []model.Chain{inp("drop"), userChain("ip", "filter", "MINE", rule(1, "accept"))}, inp("drop"))
	f := mustOne(t, (&Drift{}).Evaluate(ctx))
	if f.SubjectKey != "ip|filter|MINE" {
		t.Fatalf("%+v", f)
	}
	ctx = driftCtx(t, "ok", []model.Chain{inp("drop")}, inp("drop"), userChain("ip", "filter", "OLD", rule(1, "accept")))
	if f := mustOne(t, (&Drift{}).Evaluate(ctx)); f.SubjectKey != "ip|filter|OLD" || *f.Evidence[0].Role != "missing" {
		t.Fatalf("%+v", f)
	}
}

func TestDrift_InetChainOnce(t *testing.T) {
	in := baseChain("inet", "filter", "input", "input", "drop", rule(1, "accept", dport(80, 80)))
	ctx := driftCtx(t, "ok", []model.Chain{in}, baseChain("inet", "filter", "input", "input", "drop"))
	f := mustOne(t, (&Drift{}).Evaluate(ctx))
	if *f.Subject.Family != "inet" {
		t.Fatalf("%+v", f)
	}
}

func TestDrift_FamilyWithoutPersistentDataSkipped(t *testing.T) {
	v6 := baseChain("ip6", "filter", "INPUT", "input", "drop", rule(1, "accept", dport(80, 80)))
	ctx := driftCtx(t, "ok", []model.Chain{inp("drop"), v6}, inp("drop"))
	if fs := (&Drift{}).Evaluate(ctx); len(fs) != 0 {
		t.Fatalf("persistent không có dữ liệu ip6 thì không kết luận: %+v", fs)
	}
}

func TestMeaningfulSwaps_Quadratic500(t *testing.T) {
	var rt, ps []model.Rule
	for i := 0; i < 500; i++ {
		kind := "accept"
		if i%7 == 0 {
			kind = "drop"
		}
		rt = append(rt, rule(i+1, kind, src(fmt.Sprintf("10.%d.0.0/16", i%200)), fp(fmt.Sprintf("%016x", i))))
	}
	for i := len(rt) - 1; i >= 0; i-- {
		ps = append(ps, rt[i])
	}
	start := time.Now()
	swaps := MeaningfulSwaps("ip", rt, ps)
	if d := time.Since(start); d > 200*time.Millisecond*raceSlowdown {
		t.Fatalf("500 rule mất %v", d)
	}
	if len(swaps) == 0 {
		t.Fatal("kỳ vọng có cặp đổi chỗ có ý nghĩa")
	}
}

func TestDrift_Meta(t *testing.T) {
	p := &Drift{}
	if p.Code() != "DRIFT" || len(p.OriginScope()) != 1 || p.DependsOnReach("chain") {
		t.Fatal("meta sai")
	}
}
