package policy

import (
	"testing"

	"itablev2/engine/internal/model"
	"itablev2/engine/internal/policyconfig"
	"itablev2/engine/internal/walk"
)

// ropt là tuỳ chọn dựng rule trong test.
type ropt func(r *model.Rule)

// rule dựng rule với verdict kind và tuỳ chọn.
func rule(pos int, kind string, opts ...ropt) model.Rule {
	fp := "00000000000000" + string(rune('a'+pos/16%16)) + string(rune('a'+pos%16))
	r := model.Rule{Position: pos, Raw: "-A X -j " + kind, OriginTag: "user", MatchPrecision: "exact",
		EffectiveMatch: "normal", Fingerprint: fp, Occurrence: 1}
	r.Match.UnmodeledMatches = []string{}
	r.Verdict.Kind = kind
	for _, o := range opts {
		o(&r)
	}
	return r
}

func src(s ...string) ropt  { return func(r *model.Rule) { r.Match.Src = s } }
func proto(p string) ropt   { return func(r *model.Rule) { r.Match.Proto = &p } }
func dport(lo, hi int) ropt { return func(r *model.Rule) { r.Match.Dport = [][2]int{{lo, hi}} } }
func occ(n int) ropt        { return func(r *model.Rule) { r.Occurrence = n } }
func tag(t string) ropt     { return func(r *model.Rule) { r.OriginTag = t } }
func overApprox() ropt      { return func(r *model.Rule) { r.MatchPrecision = "over_approx" } }
func target(t string) ropt  { return func(r *model.Rule) { r.Verdict.Target = &t } }
func fp(f string) ropt      { return func(r *model.Rule) { r.Fingerprint = f } }
func inIf(i string) ropt    { return func(r *model.Rule) { r.Match.InIf = &i } }

// base dựng base chain với policy cho trước ("accept"/"drop"/"").
func baseChain(fam, table, name, hook, pol string, rules ...model.Rule) model.Chain {
	h, p := hook, 0
	c := model.Chain{Family: fam, Table: table, Name: name, Builtin: true, Hook: &h, Priority: &p, OriginTag: "user", Rules: rules}
	if pol != "" {
		c.Policy = &pol
	}
	return c
}

// userChain dựng chain người dùng.
func userChain(fam, table, name string, rules ...model.Rule) model.Chain {
	return model.Chain{Family: fam, Table: table, Name: name, OriginTag: "user", Rules: rules}
}

// testConfig dựng cấu hình có port nhạy cảm tcp 22, 3306 và udp 161.
func testConfig(t *testing.T) *policyconfig.Config {
	t.Helper()
	c, err := policyconfig.Validate([]byte(`{"version":"1.0","sensitive_ports":{"tcp":[[22,22],[3306,3306]],"udp":[[161,162]]}}`),
		"../../../schemas/policy-config.v1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// newCtx dựng Context từ các chain (family tự tách theo Chain.Family) và context tuỳ chọn.
func newCtx(t *testing.T, ctxData model.Context, chains ...model.Chain) *Context {
	t.Helper()
	in := &model.EngineInput{
		Server:        model.Server{IP: "10.0.0.5"},
		SectionStatus: map[string]string{SecRulesetIP: "ok", SecRulesetIP6: "ok", SecRoutes: "ok", SecListen: "ok", SecInterfaces: "ok"},
		Rulesets:      []model.Ruleset{{Chains: chains}},
		Context:       ctxData,
	}
	return &Context{In: in, Cfg: testConfig(t), Walkers: map[string]*walk.Walker{
		"ip": walk.NewWalker(in.Rulesets, "ip"), "ip6": walk.NewWalker(in.Rulesets, "ip6")}}
}

func strp(s string) *string { return &s }
func intp(i int) *int       { return &i }
