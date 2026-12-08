package trace

import (
	"net/netip"

	"itablev2/engine/internal/model"
)

// ropt là tuỳ chọn dựng rule trong test.
type ropt func(r *model.Rule)

// rule dựng rule với verdict kind, fingerprint theo vị trí và các tuỳ chọn.
func rule(pos int, kind string, opts ...ropt) model.Rule {
	fp := "00000000000000" + string(rune('a'+pos/16%16)) + string(rune('a'+pos%16))
	r := model.Rule{Position: pos, Raw: "raw", OriginTag: "user", MatchPrecision: "exact",
		EffectiveMatch: "normal", Fingerprint: fp, Occurrence: 1}
	r.Match.UnmodeledMatches = []string{}
	r.Verdict.Kind = kind
	for _, o := range opts {
		o(&r)
	}
	return r
}

func src(s ...string) ropt    { return func(r *model.Rule) { r.Match.Src = s } }
func dst(s ...string) ropt    { return func(r *model.Rule) { r.Match.Dst = s } }
func srcNeg() ropt            { return func(r *model.Rule) { r.Match.SrcNeg = true } }
func proto(p string) ropt     { return func(r *model.Rule) { r.Match.Proto = &p } }
func dport(lo, hi int) ropt   { return func(r *model.Rule) { r.Match.Dport = [][2]int{{lo, hi}} } }
func anyPort(p int) ropt      { return func(r *model.Rule) { r.Match.AnyPort = [][2]int{{p, p}} } }
func inIf(i string) ropt      { return func(r *model.Rule) { r.Match.InIf = &i } }
func outIf(i string) ropt     { return func(r *model.Rule) { r.Match.OutIf = &i } }
func states(s ...string) ropt { return func(r *model.Rule) { r.Match.State = s } }
func unmodeled() ropt {
	return func(r *model.Rule) { r.Match.UnmodeledMatches = []string{"-m string"} }
}
func overApprox() ropt     { return func(r *model.Rule) { r.MatchPrecision = "over_approx" } }
func target(t string) ropt { return func(r *model.Rule) { r.Verdict.Target = &t } }
func opt(k, v string) ropt {
	return func(r *model.Rule) { r.Verdict.Options = map[string]any{k: v} }
}

// mustAddr parse địa chỉ IP.
func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }

// pkt dựng gói tcp tới dport.
func pkt(srcIP, dstIP string, dp int) Packet {
	d := dp
	return Packet{Src: netip.MustParseAddr(srcIP), Dst: netip.MustParseAddr(dstIP), Proto: "tcp", Dport: &d}
}

// baseChain dựng base chain với policy (accept/drop/"").
func baseChain(fam, table, name, hook string, prio int, pol string, rules ...model.Rule) model.Chain {
	h, p := hook, prio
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

// input dựng EngineInput với các chain, địa chỉ local 10.0.0.5 và section ruleset ok.
func input(chains ...model.Chain) model.EngineInput {
	one := 1
	return model.EngineInput{
		Server:        model.Server{IP: "10.0.0.5"},
		SectionStatus: map[string]string{"RULESET_RUNTIME_ip": "ok", "RULESET_RUNTIME_ip6": "ok"},
		Rulesets:      []model.Ruleset{{Chains: chains}},
		Context: model.Context{
			Interfaces: []model.Interface{{Name: "eth0", Addrs: []model.Addr{{Family: "ip", Cidr: "10.0.0.5/24"}, {Family: "ip6", Cidr: "2001:db8::5/64"}}}},
			Sysctl:     model.Sysctl{IPForward: &one},
		},
	}
}
