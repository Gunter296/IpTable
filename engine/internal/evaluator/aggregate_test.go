package evaluator

import (
	"testing"

	"itablev2/engine/internal/model"
	"itablev2/engine/internal/policy"
	. "itablev2/engine/internal/policy/rrtest"
)

// aggInput dựng input có bốn rule /24 liền nhau mở tcp 80 (gộp thành /22 BROAD).
func aggInput() model.EngineInput {
	var rs []RuleSpec
	for _, s := range []string{"10.0.0.0/24", "10.0.1.0/24", "10.0.2.0/24", "10.0.3.0/24"} {
		rs = append(rs, R("accept", Src(s), Proto("tcp"), Dport(80, 80)))
	}
	return model.EngineInput{
		Server: model.Server{IP: "203.0.113.10"},
		SectionStatus: map[string]string{policy.SecRulesetIP: "ok", policy.SecRulesetIP6: "empty", policy.SecRoutes: "ok",
			policy.SecListen: "ok", policy.SecCompleteness: "ok"},
		Rulesets: RS("ip", Base("filter", "INPUT", "input", 0, "drop", rs...)),
	}
}

func TestEvaluate_AggregateRunsAfterRuleFindings(t *testing.T) {
	res, err := Evaluate(aggInput(), testCfg(t, `{"version":"1.2"}`), "0.1.0")
	if err != nil {
		t.Fatal(err)
	}
	var agg []model.Finding
	for _, f := range res.Findings {
		if f.Subject.Scope == "exposure" {
			agg = append(agg, f)
		}
	}
	if len(agg) != 1 || agg[0].PolicyCode != "BROAD" || *agg[0].Subject.RefName != "10.0.0.0/22" || !agg[0].Primary {
		t.Fatalf("%+v", agg)
	}
}

func TestEvaluate_AggregateRespectsDisabledPolicy(t *testing.T) {
	res, err := Evaluate(aggInput(), testCfg(t, `{"version":"1.2","policies":{"BROAD":{"enabled":false}}}`), "0.1.0")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range res.Findings {
		if f.Subject.Scope == "exposure" {
			t.Fatalf("BROAD tắt thì không có finding gộp: %+v", f)
		}
	}
}
