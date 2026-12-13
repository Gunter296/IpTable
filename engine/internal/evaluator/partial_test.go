package evaluator

import (
	"encoding/json"
	"testing"

	"itablev2/engine/internal/model"
	"itablev2/engine/internal/policy"
	. "itablev2/engine/internal/policy/rrtest"
	"itablev2/engine/internal/policyconfig"
	"itablev2/engine/internal/schemas"
)

// partialInput dựng input có PUB-MGMT (ip, ip6) và NO-FINAL-DROP (ip INPUT accept không DROP cuối) cộng cấu hình completeness.
func partialInput(opts ...CtxOpt) model.EngineInput {
	acc := R("accept", Src("203.0.113.0/24"), Proto("tcp"), Dport(22, 22))
	acc6 := R("accept", Src("2001:db8:1::/48"), Proto("tcp"), Dport(22, 22))
	in := model.EngineInput{
		Server: model.Server{IP: "192.0.2.77"},
		SectionStatus: map[string]string{policy.SecRulesetIP: "ok", policy.SecRulesetIP6: "ok", policy.SecRoutes: "ok",
			policy.SecListen: "ok", policy.SecCompleteness: "ok"},
		Rulesets: append(RS("ip", Base("filter", "INPUT", "input", 0, "accept", acc), Base("raw", "PREROUTING", "prerouting", -300, "accept")),
			RS("ip6", Base("filter", "INPUT", "input", 0, "drop", acc6))...),
	}
	With(&in, opts...)
	return in
}

// runPartial chạy PUB-MGMT và NO-FINAL-DROP và trả finding theo mã+family.
func runPartial(t *testing.T, in model.EngineInput) map[string]model.Finding {
	t.Helper()
	cfg := loadRealCfg(t)
	res, err := EvaluateWith(in, cfg, EngineVersion, []policy.Policy{&policy.PubMgmt{}, &policy.NoFinalDrop{}})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]model.Finding{}
	for _, f := range res.Findings {
		fam := ""
		if f.Subject.Rule != nil {
			fam = f.Subject.Rule.Family
		} else if f.Subject.Family != nil {
			fam = *f.Subject.Family
		}
		out[f.PolicyCode+"/"+fam] = f
	}
	return out
}

// loadRealCfg nạp config/policy.v1.yaml.
func loadRealCfg(t *testing.T) *policyconfig.Config {
	t.Helper()
	cfg, err := policyconfig.Load(policyYAML, cfgSchemaGo)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestPartial_StructuralOnlySameTable(t *testing.T) {
	fs := runPartial(t, partialInput(Capture("ip", "raw", 10, 9)))
	if f := fs["NO-FINAL-DROP/ip"]; f.Confidence != "full" {
		t.Fatalf("NO-FINAL-DROP filter ip không partial khi chỉ raw thiếu: %+v", f)
	}
}

func TestPartial_ReachAnyTableOfFamily(t *testing.T) {
	fs := runPartial(t, partialInput(Capture("ip", "raw", 10, 9)))
	if fs["PUB-MGMT/ip"].Confidence != "partial" {
		t.Fatalf("PUB-MGMT ip phải partial: %+v", fs["PUB-MGMT/ip"])
	}
	if fs["PUB-MGMT/ip6"].Confidence != "full" {
		t.Fatalf("PUB-MGMT ip6 không partial: %+v", fs["PUB-MGMT/ip6"])
	}
}

func TestPartial_FilterMissingMakesNoFinalDropPartial(t *testing.T) {
	fs := runPartial(t, partialInput(Capture("ip", "filter", 10, 9)))
	if fs["NO-FINAL-DROP/ip"].Confidence != "partial" {
		t.Fatalf("%+v", fs["NO-FINAL-DROP/ip"])
	}
}

func TestPartial_InetStructuralEitherFamily(t *testing.T) {
	in := partialInput(Capture("ip6", "filter", 10, 9))
	in.Rulesets = RSNft("192.0.2.77", Inet(Base("filter", "input", "input", 0, "accept")))
	in.SectionStatus[policy.SecRulesetIP6] = "ok"
	fs := runPartial(t, in)
	f := fs["NO-FINAL-DROP/inet"]
	if f.PolicyCode == "" || f.Confidence != "partial" {
		t.Fatalf("%+v", fs)
	}
}

func TestPartial_NoSeverityChange(t *testing.T) {
	full := runPartial(t, partialInput())
	part := runPartial(t, partialInput(Capture("ip", "raw", 10, 9)))
	if full["PUB-MGMT/ip"].Severity != part["PUB-MGMT/ip"].Severity || full["PUB-MGMT/ip"].FindingKey != part["PUB-MGMT/ip"].FindingKey {
		t.Fatal("partial không được đổi severity/key")
	}
}

// plainPolicy là policy giả KHÔNG cài ReachAware.
type plainPolicy struct{ fakePolicy }

func TestPartial_UnknownPolicyTreatedStructural(t *testing.T) {
	run := func(table string) string {
		in := partialInput(Capture("ip", table, 10, 9))
		cfg := loadRealCfg(t)
		res, err := EvaluateWith(in, cfg, EngineVersion, []policy.Policy{&plainPolicy{fakePolicy{code: "DUPLICATE", severity: "low"}}})
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range res.Findings {
			if f.Subject.Rule != nil && f.Subject.Rule.Family == "ip" && f.Subject.Rule.Table == "filter" {
				return f.Confidence
			}
		}
		t.Fatal("không có finding ip/filter")
		return ""
	}
	if run("raw") != "full" || run("filter") != "partial" {
		t.Fatal("policy không ReachAware phải coi là cấu trúc")
	}
}

func TestPartial_CaptureIncompleteItselfNotMarked(t *testing.T) {
	in := partialInput(Capture("ip", "filter", 10, 9))
	cfg := loadRealCfg(t)
	res, _ := EvaluateWith(in, cfg, EngineVersion, []policy.Policy{&policy.CaptureIncomplete{}})
	if len(res.Findings) != 1 || res.Findings[0].Confidence != "full" {
		t.Fatalf("%+v", res.Findings)
	}
}

// edgeInput dựng input có một cạnh input ip và một cạnh ip6.
func edgeInput(opts ...CtxOpt) model.EngineInput { return partialInput(opts...) }

func TestEdgesPartial_FamilyIncomplete(t *testing.T) {
	cfg := loadRealCfg(t)
	res, err := Evaluate(edgeInput(Capture("ip", "raw", 10, 9)), cfg, EngineVersion)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, e := range res.Edges {
		got[e.Family] = e.Confidence
	}
	if got["ip"] != "partial" || got["ip6"] != "full" {
		t.Fatalf("confidence theo family sai: %v", got)
	}
}

func TestEdgesPartial_NoIncompleteAllFull(t *testing.T) {
	res, err := Evaluate(edgeInput(), loadRealCfg(t), EngineVersion)
	if err != nil || len(res.Edges) == 0 {
		t.Fatal(err, res.Edges)
	}
	for _, e := range res.Edges {
		if e.Confidence != "full" {
			t.Fatalf("%+v", e)
		}
	}
}

func TestEdgeSchema_ConfidenceField(t *testing.T) {
	sch, err := schemas.Compile("../../../schemas/edge.v1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	res, _ := Evaluate(edgeInput(Capture("ip", "raw", 10, 9)), loadRealCfg(t), EngineVersion)
	b, _ := json.Marshal(res.Edges[0])
	if err := schemas.ValidateBytes(sch, b); err != nil {
		t.Fatalf("edge 1.1 hợp lệ: %v", err)
	}
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	delete(m, "confidence")
	b10, _ := json.Marshal(m)
	if err := schemas.ValidateBytes(sch, b10); err != nil {
		t.Fatalf("edge 1.0 (không confidence) vẫn hợp lệ: %v", err)
	}
	m["confidence"] = "bogus"
	bad, _ := json.Marshal(m)
	if err := schemas.ValidateBytes(sch, bad); err == nil {
		t.Fatal("confidence lạ phải bị từ chối")
	}
}
