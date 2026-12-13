package policy

import (
	"sort"

	"itablev2/engine/internal/model"
	"itablev2/engine/internal/netset"
	"itablev2/engine/internal/reach"
	"itablev2/engine/internal/walk"
)

// Tunnel là policy TUNNEL: ACCEPT từ nguồn thuộc tunnel/VPN; hạ một bậc phần thuộc VPN đã kiểm soát (D-158…D-160).
type Tunnel struct{}

// Code trả mã policy.
func (*Tunnel) Code() string { return "TUNNEL" }

// Required trả section bắt buộc.
func (*Tunnel) Required() []string { return []string{SecRulesetIP} }

// OriginScope: chỉ rule do người dùng đặt (D-005).
func (*Tunnel) OriginScope() []string { return []string{"user"} }

// DependsOnReach: TUNNEL dùng tập nguồn tới được.
func (*Tunnel) DependsOnReach(string) bool { return true }

// tunAgg gom kết luận TUNNEL của một (rule, phần) qua các family.
type tunAgg struct {
	visit    walk.Visit
	part     string
	sev      string
	partial  bool
	evidence []model.Evidence
}

// Evaluate sinh finding TUNNEL cho từng phần (controlled/other) của nguồn tunnel.
func (p *Tunnel) Evaluate(ctx *Context) []model.Finding {
	aggs := map[string]*tunAgg{}
	var order []string
	for _, fam := range activeFamilies(ctx) {
		for _, vr := range inputAccepts(ctx, fam) {
			if vr.Visit.Rule.OriginTag != "user" {
				continue
			}
			order = p.collect(ctx, fam, vr, aggs, order)
		}
	}
	out := []model.Finding{}
	for _, k := range order {
		a := aggs[k]
		conf := "full"
		if a.partial {
			conf = "partial"
		}
		out = append(out, ctx.RuleFindingPart(p.Code(), a.sev, conf, a.visit.Chain, a.visit.Rule, a.part,
			"Nguồn tunnel/VPN được ACCEPT", dedupEvidence(a.evidence)))
	}
	return out
}

// collect chấm một Visit: tách Tun thành phần đã kiểm soát và phần còn lại rồi cộng vào aggs.
func (p *Tunnel) collect(ctx *Context, fam string, vr reach.VisitResult, aggs map[string]*tunAgg, order []string) []string {
	cl := ClassifySource(ctx, fam, vr)
	if cl.Tun.Empty() || contextExempt(vr.Visit, cl.Src) {
		return order
	}
	mgmt := portPropsOf(ctx, vr).mgmt
	ctl, other, why := splitControlled(ctx, vr.Visit, cl.Tun)
	for _, part := range []struct {
		name string
		set  netset.PrefixSet
	}{{"other", other}, {"controlled", ctl}} {
		if part.set.Empty() {
			continue
		}
		sev := baseTunnelSeverity(ctx, fam, part.set, mgmt)
		ev := tunnelEvidence(ctx, vr.Visit, part.set)
		if part.name == "controlled" {
			sev = lowerSeverity(sev)
			ev = append(ev, model.Evidence{Kind: "note", Detail: "VPN đã kiểm soát: " + why})
		}
		key := ruleHitKey(vr.Visit, expHit{code: "TUNNEL", part: part.name})
		a := aggs[key]
		if a == nil {
			a = &tunAgg{visit: vr.Visit, part: part.name, sev: sev}
			aggs[key], order = a, append(order, key)
		}
		a.sev = maxSev(a.sev, sev)
		a.partial = a.partial || cl.Partial
		a.evidence = append(a.evidence, ev...)
	}
	return order
}

// baseTunnelSeverity trả High khi nguồn không giới hạn trong tunnel, khối rộng hơn broad_prefix hoặc mgmt; còn lại Medium.
func baseTunnelSeverity(ctx *Context, fam string, tun netset.PrefixSet, mgmt bool) string {
	if mgmt || blockWidth(tun) < prefixLimit(fam, ctx.Cfg.Thresholds.BroadPrefix) {
		return "high"
	}
	return "medium"
}

// lowerSeverity hạ severity một bậc (High → Medium, Medium → Low).
func lowerSeverity(s string) string {
	switch s {
	case "high":
		return "medium"
	case "medium":
		return "low"
	}
	return s
}

// splitControlled tách phần tunnel thuộc VPN kiểm soát (-i khớp controlled.ifaces, hoặc giao controlled.ranges) và phần còn lại.
func splitControlled(ctx *Context, v walk.Visit, tun netset.PrefixSet) (ctl, other netset.PrefixSet, why string) {
	for _, r := range pathRules(v) {
		if r.Match.InIf != nil && !r.Match.InIfNeg && ctx.Cfg.MatchControlledIface(*r.Match.InIf) {
			return tun, netset.FromPrefixes(nil), "iface " + *r.Match.InIf
		}
	}
	rs, err := netset.FromStrings(ctx.Cfg.Tunnel.Controlled.Ranges)
	if err != nil || len(ctx.Cfg.Tunnel.Controlled.Ranges) == 0 {
		return netset.FromPrefixes(nil), tun, ""
	}
	return tun.Intersect(rs), tun.Subtract(rs), "dải " + join(ctx.Cfg.Tunnel.Controlled.Ranges)
}

// tunnelEvidence dựng evidence: interface/dải tunnel khớp và CIDR phần nguồn.
func tunnelEvidence(ctx *Context, v walk.Visit, set netset.PrefixSet) []model.Evidence {
	cidrs := set.Strings()
	sort.Strings(cidrs)
	ev := []model.Evidence{{Kind: "address", Detail: "nguồn tunnel: " + join(cidrs), Data: map[string]any{"cidrs": cidrs}}}
	if i := tunnelIface(ctx, v); i != "" {
		ev = append(ev, model.Evidence{Kind: "note", Detail: "interface tunnel: " + i})
	} else if len(ctx.Cfg.Tunnel.Ranges) > 0 {
		ev = append(ev, model.Evidence{Kind: "note", Detail: "dải tunnel: " + join(ctx.Cfg.Tunnel.Ranges)})
	}
	return ev
}
