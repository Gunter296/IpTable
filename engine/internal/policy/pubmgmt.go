package policy

import (
	"net/netip"
	"sort"

	"itablev2/engine/internal/model"
	"itablev2/engine/internal/netset"
	"itablev2/engine/internal/walk"
)

// PubMgmt là policy PUB-MGMT: IP public ACCEPT vào port quản trị/nhạy cảm (D-038, D-133).
type PubMgmt struct{}

// Code trả mã policy.
func (*PubMgmt) Code() string { return "PUB-MGMT" }

// Required trả các section bắt buộc: ruleset ip và routes (ip6 chỉ xét khi section ip6 dùng được).
func (*PubMgmt) Required() []string { return []string{SecRulesetIP, SecRoutes} }

// OriginScope: PUB-MGMT áp cho mọi origin_tag (D-005).
func (*PubMgmt) OriginScope() []string { return nil }

// Evaluate duyệt hook input của từng family và sinh finding cho ACCEPT từ nguồn public tới port nhạy cảm.
func (p *PubMgmt) Evaluate(ctx *Context) []model.Finding {
	out := []model.Finding{}
	seen := map[string]bool{}
	for _, fam := range []string{"ip", "ip6"} {
		if fam == "ip6" && !statusOK(ctx.In.SectionStatus[SecRulesetIP6]) {
			continue
		}
		visits, _ := ctx.Walkers[fam].Visits("input")
		for _, v := range visits {
			f, ok := p.visitFinding(ctx, fam, v)
			if ok && !seen[f.FindingKey] {
				seen[f.FindingKey] = true
				out = append(out, f)
			}
		}
	}
	return out
}

// statusOK cho biết section dùng được (ok hoặc empty).
func statusOK(s string) bool { return s == "ok" || s == "empty" }

// visitFinding đánh giá một Visit; ok=false nếu không vi phạm.
func (p *PubMgmt) visitFinding(ctx *Context, fam string, v walk.Visit) (model.Finding, bool) {
	r := v.Rule
	if r.Verdict.Kind != "accept" || r.Occurrence != 1 || !InScope(p, r.OriginTag) || !acceptsNew(r) {
		return model.Finding{}, false
	}
	src, srcAny, partial := effectiveSrc(v, fam)
	if srcAny || !portsSensitive(ctx, v) {
		return model.Finding{}, false
	}
	pub := netset.PublicPart(src)
	pub = pub.Subtract(routedSet(ctx, fam))
	if pub.Empty() {
		return model.Finding{}, false
	}
	conf := "full"
	if partial || familyIncomplete(ctx, fam) {
		conf = "partial"
	}
	ev := pubEvidence(ctx, fam, v, pub)
	f := ctx.RuleFinding(p.Code(), "critical", conf, v.Chain, r, "IP public được ACCEPT vào port quản trị/nhạy cảm", ev)
	return f, true
}

// effectiveSrc tính nguồn hiệu lực của chuỗi (D-038): giao src của rule và mọi lệnh jump.
// srcAny = không giới hạn nguồn; partial = có rule over_approx hoặc nguồn phủ định trên đường đi.
func effectiveSrc(v walk.Visit, fam string) (set netset.PrefixSet, srcAny bool, partial bool) {
	set = netset.All(fam)
	srcAny = true
	for _, r := range append(append([]*model.Rule(nil), v.Jumps...), v.Rule) {
		if r.MatchPrecision != "exact" {
			partial = true
		}
		if r.Match.SrcNeg || r.Match.SrcSet != nil || r.Match.SrcRangeRaw != nil {
			partial = true
		}
		if r.Match.Src == nil || r.Match.SrcNeg {
			continue
		}
		s, err := netset.FromStrings(r.Match.Src)
		if err != nil {
			partial = true
			continue
		}
		srcAny = false
		set = set.Intersect(s)
	}
	return set, srcAny, partial
}

// acceptsNew cho biết rule ACCEPT nhận được kết nối mới.
func acceptsNew(r *model.Rule) bool {
	st := r.Match.State
	if st == nil || r.Match.StateNeg {
		return true
	}
	for _, s := range st {
		if s == "NEW" {
			return true
		}
	}
	return false
}

// portsSensitive cho biết dport hiệu lực của chuỗi giao với port nhạy cảm của proto.
func portsSensitive(ctx *Context, v walk.Visit) bool {
	ports := netset.NewPortSet(nil)
	proto := ""
	for _, r := range append(append([]*model.Rule(nil), v.Jumps...), v.Rule) {
		if r.Match.Proto != nil && !r.Match.ProtoNeg {
			proto = *r.Match.Proto
		}
		if r.Match.AnyPort != nil {
			ports = ports.Intersect(netset.NewPortSet(r.Match.AnyPort))
		} else if r.Match.Dport != nil && !r.Match.PortNeg {
			ports = ports.Intersect(netset.NewPortSet(r.Match.Dport))
		}
	}
	for _, pr := range []string{"tcp", "udp"} {
		if (proto == "" || proto == pr) && !ports.Intersect(netset.NewPortSet(ctx.Cfg.SensitiveRanges(pr))).Empty() {
			return true
		}
	}
	return false
}

// routedSet là hợp các dst của route (không phải default) của family: dải public đã có route nội bộ (D-017).
func routedSet(ctx *Context, fam string) netset.PrefixSet {
	var ps []netip.Prefix
	for _, rt := range ctx.In.Context.Routes {
		if rt.Family != fam || rt.Dst == nil {
			continue
		}
		pf, err := netip.ParsePrefix(*rt.Dst)
		if err != nil || pf.Bits() == 0 {
			continue
		}
		ps = append(ps, pf)
	}
	return netset.FromPrefixes(ps)
}

// familyIncomplete cho biết có table nào của family bị CAPTURE-INCOMPLETE (D-152, policy "tới được").
func familyIncomplete(ctx *Context, fam string) bool {
	for _, c := range ctx.In.Context.Capture {
		if c.Family == fam && c.ExpectedRules != nil && c.CapturedRules != nil && *c.CapturedRules < *c.ExpectedRules {
			return true
		}
	}
	return false
}

// pubEvidence dựng evidence: danh sách CIDR public và các lệnh jump trên đường đi.
func pubEvidence(ctx *Context, fam string, v walk.Visit, pub netset.PrefixSet) []model.Evidence {
	cidrs := pub.Strings()
	sort.Strings(cidrs)
	ev := []model.Evidence{{Kind: "address", Detail: "CIDR public: " + join(cidrs), Data: map[string]any{"cidrs": cidrs}}}
	role := "via_jump"
	for i, j := range v.Jumps {
		ch := ctx.Walkers[fam].Chain(v.Chain.Table, v.Path[i].Chain)
		if ch == nil {
			continue
		}
		ref := model.RuleRefOf(ch, j)
		ev = append(ev, model.Evidence{Kind: "related_rule", Role: &role, Rule: &ref, Detail: "lệnh jump trên đường đi"})
	}
	return ev
}

// join nối các chuỗi bằng ", ".
func join(s []string) string {
	out := ""
	for i, x := range s {
		if i > 0 {
			out += ", "
		}
		out += x
	}
	return out
}
