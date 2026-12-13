package policy_test

import (
	"testing"

	"itablev2/engine/internal/evaluator"
	"itablev2/engine/internal/model"
	"itablev2/engine/internal/policy"
	. "itablev2/engine/internal/policy/rrtest"
	"itablev2/engine/internal/policyconfig"
)

// evalIn chạy Evaluate đầy đủ trên input.
func evalIn(t *testing.T, in model.EngineInput) model.EngineResult {
	t.Helper()
	cfg, err := policyconfig.Load("../../../config/policy.v1.yaml", "../../../schemas/policy-config.v1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	res, err := evaluator.Evaluate(in, cfg, evaluator.EngineVersion)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// v6Input dựng input có ip6 INPUT policy ACCEPT, socket [::]:111 và địa chỉ global (hoặc thiếu LISTENING_SOCKETS).
func v6Input(listenStatus string) model.EngineInput {
	fam, scope := "ip6", "global"
	in := model.EngineInput{
		Server: model.Server{IP: "192.0.2.20"},
		SectionStatus: map[string]string{policy.SecRulesetIP: "ok", policy.SecRulesetIP6: "ok", policy.SecListen: listenStatus,
			policy.SecInterfaces: "ok"},
		Rulesets: append(RS("ip", Base("filter", "INPUT", "input", 0, "drop")), RS("ip6", Base("filter", "INPUT", "input", 0, "accept"))...),
	}
	With(&in, Listens(model.Listen{Proto: "tcp", Family: &fam, BindAddr: "::", Port: 111}),
		Interfaces(model.Interface{Name: "eth0", Addrs: []model.Addr{{Family: "ip6", Cidr: "2001:db8::5/64", Scope: &scope}}}))
	return in
}

func TestIpv6Bypass_PairsWithNoFinalDropAsSecondary(t *testing.T) {
	res := evalIn(t, v6Input("ok"))
	var nfd, bypass *model.Finding
	for i := range res.Findings {
		switch res.Findings[i].PolicyCode {
		case "NO-FINAL-DROP":
			nfd = &res.Findings[i]
		case "IPV6-BYPASS":
			bypass = &res.Findings[i]
		}
	}
	if nfd == nil || bypass == nil {
		t.Fatalf("thiếu finding: %+v", res.Findings)
	}
	if !nfd.Primary || bypass.Primary || bypass.PrimaryKey == nil || *bypass.PrimaryKey != nfd.FindingKey {
		t.Fatalf("chính/phụ sai: nfd=%+v bypass=%+v", nfd, bypass)
	}
}

func TestIpv6Bypass_MissingListenSkipped(t *testing.T) {
	res := evalIn(t, v6Input("not_available"))
	for _, s := range res.Skipped {
		if s.PolicyCode == "IPV6-BYPASS" {
			return
		}
	}
	t.Fatalf("IPV6-BYPASS phải vào skipped: %+v", res.Skipped)
}
