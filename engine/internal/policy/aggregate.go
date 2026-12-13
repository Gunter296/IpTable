package policy

import (
	"fmt"
	"net/netip"
	"sort"

	"itablev2/engine/internal/canon"
	"itablev2/engine/internal/model"
	"itablev2/engine/internal/netset"
)

// AggregateExposure là bước hậu xử lý gộp ngang theo port (scope exposure, spec aggregate 5.2). Không nằm trong Registry:
// evaluator chạy sau các policy phơi lộ, khi Context.RuleFindings đã có; finding mang PolicyCode của khối (PUB-WIDE, BROAD...).
type AggregateExposure struct{}

// Code trả mã nội bộ của bước gộp (không vào policy_def).
func (*AggregateExposure) Code() string { return "EXPOSURE-AGG" }

// Required: ruleset runtime.
func (*AggregateExposure) Required() []string { return []string{SecRulesetIP} }

// OriginScope: mọi origin (từng mã tự lọc origin theo userOnlyCodes).
func (*AggregateExposure) OriginScope() []string { return nil }

// DependsOnReach: dùng tập nguồn và port tới được (D-152).
func (*AggregateExposure) DependsOnReach(string) bool { return true }

// SetRuleFindings lập chỉ mục finding theo subject_key để bước gộp biết rule góp vào đã báo gì (D-165).
func (c *Context) SetRuleFindings(fs []model.Finding) {
	c.RuleFindings = map[string][]model.Finding{}
	for _, f := range fs {
		c.RuleFindings[f.SubjectKey] = append(c.RuleFindings[f.SubjectKey], f)
	}
}

// aggHit là một kết luận gộp của một khối nguồn trên một đoạn port.
type aggHit struct {
	code, sev string
	block     netip.Prefix
	ports     [2]int
	partial   bool
	views     []VisitView
	reason    string
}

// segment là một đoạn port liên tục cùng tập Visit mở nó.
type segment struct {
	lo, hi int
	views  []VisitView
}

// Evaluate gộp nguồn liền nhau theo (family, proto, port), chấm khối và chỉ giữ kết luận mới so với từng rule (D-165).
func (a *AggregateExposure) Evaluate(ctx *Context) []model.Finding {
	out := []model.Finding{}
	for _, fam := range activeFamilies(ctx) {
		views := aggViews(ctx, fam)
		for _, pr := range []string{"tcp", "udp"} {
			var hits []aggHit
			for _, sg := range portSegments(views, pr) {
				hits = append(hits, segmentHits(ctx, fam, pr, sg)...)
			}
			out = append(out, mergeHits(ctx, fam, pr, hits)...)
		}
	}
	return out
}

// aggViews giữ Visit có nguồn khai báo trực tiếp (không phủ định, ipset, iprange) và không phải ALL-PORTS.
func aggViews(ctx *Context, fam string) []VisitView {
	var out []VisitView
	for _, v := range viewsOf(ctx, fam) {
		if v.Class.All || v.AllPorts || !directSources(v) {
			continue
		}
		out = append(out, v)
	}
	return out
}

// directSources cho biết mọi rule trên đường đi chỉ dùng nguồn khai báo trực tiếp (D-041: ipset, dải thô, phủ định không gộp).
func directSources(v VisitView) bool {
	for _, r := range pathRules(v.VR.Visit) {
		if r.Match.SrcNeg || r.Match.SrcSet != nil || r.Match.SrcRangeRaw != nil {
			return false
		}
	}
	return true
}

// portSegments chia trục port của proto thành các đoạn có cùng tập Visit (quét theo điểm cắt); chỉ giữ đoạn có ít nhất hai Visit.
func portSegments(views []VisitView, pr string) []segment {
	delta := map[int][]cut{}
	for i, v := range views {
		for _, r := range v.Ports[pr].Ranges() {
			delta[r[0]] = append(delta[r[0]], cut{i, true})
			delta[r[1]+1] = append(delta[r[1]+1], cut{i, false})
		}
	}
	pts := make([]int, 0, len(delta))
	for p := range delta {
		pts = append(pts, p)
	}
	sort.Ints(pts)
	active := map[int]bool{}
	var out []segment
	for i, p := range pts {
		for _, c := range delta[p] {
			if c.open {
				active[c.view] = true
			} else {
				delete(active, c.view)
			}
		}
		if i+1 < len(pts) && len(active) >= 2 {
			out = append(out, segment{lo: p, hi: pts[i+1] - 1, views: pickViews(views, active)})
		}
	}
	return out
}

// cut là một điểm mở hoặc đóng đoạn port của một Visit.
type cut struct {
	view int
	open bool
}

// pickViews trả các Visit đang hoạt động theo thứ tự ban đầu.
func pickViews(views []VisitView, active map[int]bool) []VisitView {
	idx := make([]int, 0, len(active))
	for i := range active {
		idx = append(idx, i)
	}
	sort.Ints(idx)
	out := make([]VisitView, len(idx))
	for k, i := range idx {
		out[k] = views[i]
	}
	return out
}

// segmentHits gộp nguồn của các Visit trong đoạn thành khối và chấm từng khối có ít nhất hai rule góp vào.
func segmentHits(ctx *Context, fam, pr string, sg segment) []aggHit {
	union := netset.FromPrefixes(nil)
	for _, v := range sg.views {
		union = union.Union(v.Class.Src)
	}
	var out []aggHit
	for _, blk := range union.Prefixes() {
		contrib := contributors(sg.views, blk)
		if len(contrib) < 2 || !strictlyWider(blk, contrib) {
			continue
		}
		out = append(out, scoreBlock(ctx, fam, pr, sg, blk, contrib)...)
	}
	return out
}

// contributors trả các Visit có nguồn nằm trong khối.
func contributors(views []VisitView, blk netip.Prefix) []VisitView {
	var out []VisitView
	set := netset.FromPrefixesOne(blk)
	for _, v := range views {
		if set.Covers(v.Class.Src) {
			out = append(out, v)
		}
	}
	return out
}

// strictlyWider cho biết khối rộng hơn ít nhất một nguồn góp vào (khối trùng đúng nguồn rule thì không có gì mới).
func strictlyWider(blk netip.Prefix, contrib []VisitView) bool {
	for _, v := range contrib {
		if !netset.FromPrefixesOne(blk).Subtract(v.Class.Src).Empty() {
			return true
		}
	}
	return false
}

// scoreBlock chấm khối bằng bảng 5.3 rồi lọc theo D-165 (severity cao hơn hoặc mã mới so với finding của các rule góp vào).
func scoreBlock(ctx *Context, fam, pr string, sg segment, blk netip.Prefix, contrib []VisitView) []aggHit {
	partial, exempt, allUser := false, true, true
	set := netset.FromPrefixesOne(blk)
	for _, v := range contrib {
		partial = partial || v.Class.Partial
		exempt = exempt && contextExempt(v.VR.Visit, set)
		allUser = allUser && v.VR.Visit.Rule.OriginTag == "user"
	}
	cl := ClassifySet(ctx, fam, set, partial, nil, contrib[0].VR.Visit)
	pp := portProps{mgmt: !netset.NewPortSet([][2]int{{sg.lo, sg.hi}}).Intersect(netset.NewPortSet(ctx.Cfg.SensitiveRanges(pr))).Empty()}
	maxSev, codes := existingFindings(ctx, contrib)
	var out []aggHit
	for _, h := range scoreClass(ctx, fam, cl, pp, exempt) {
		if userOnlyCodes[h.code] && !allUser {
			continue
		}
		reason := ""
		switch {
		case !codes[h.code]:
			reason = "mã policy mới so với các rule góp vào"
		case sevRank(h.sev) > maxSev:
			reason = "severity cao hơn mọi finding của các rule góp vào"
		default:
			continue
		}
		out = append(out, aggHit{code: h.code, sev: h.sev, block: blk, ports: [2]int{sg.lo, sg.hi}, partial: cl.Partial, views: contrib, reason: reason})
	}
	return out
}

// existingFindings trả mức severity cao nhất (theo sevRank) và tập mã của mọi finding (chính/phụ) của các rule góp vào.
func existingFindings(ctx *Context, contrib []VisitView) (int, map[string]bool) {
	max, codes := 0, map[string]bool{}
	for _, v := range contrib {
		ch, r := v.VR.Visit.Chain, v.VR.Visit.Rule
		for _, f := range ctx.RuleFindings[canon.RuleSubject(ch.Family, ch.Table, ch.Name, r.Fingerprint, r.Occurrence)] {
			codes[f.PolicyCode] = true
			if sevRank(f.Severity) > max {
				max = sevRank(f.Severity)
			}
		}
	}
	return max, codes
}

// mergeHits gộp các đoạn port cùng (khối, mã, severity) thành một finding mỗi nhóm.
func mergeHits(ctx *Context, fam, pr string, hits []aggHit) []model.Finding {
	type group struct {
		first aggHit
		ports [][2]int
		views []VisitView
		part  bool
	}
	groups := map[string]*group{}
	var order []string
	for _, h := range hits {
		k := h.block.String() + "|" + h.code + "|" + h.sev
		g := groups[k]
		if g == nil {
			g = &group{first: h}
			groups[k], order = g, append(order, k)
		}
		g.ports, g.views, g.part = append(g.ports, h.ports), append(g.views, h.views...), g.part || h.partial
	}
	var out []model.Finding
	for _, k := range order {
		g := groups[k]
		out = append(out, aggFinding(ctx, fam, pr, g.first, netset.NewPortSet(g.ports), g.views, g.part))
	}
	return out
}

// aggFinding dựng finding scope exposure của khối gộp (subject_key = family|proto|dải port|khối).
func aggFinding(ctx *Context, fam, pr string, h aggHit, ports netset.PortSet, views []VisitView, partial bool) model.Finding {
	ref, f, p := h.block.String(), fam, pr
	label := shortRanges(ports)
	sk := fmt.Sprintf("%s|%s|%s|%s", fam, pr, label, ref)
	conf := "full"
	if partial {
		conf = "partial"
	}
	sub := model.Subject{Scope: "exposure", Family: &f, Proto: &p, RefName: &ref}
	if rs := ports.Ranges(); len(rs) == 1 && rs[0][0] == rs[0][1] {
		port := rs[0][0]
		sub.Port = &port
	}
	return model.Finding{
		FindingKey: canon.FindingKey(ctx.In.Server.IP, h.code, sk), PolicyCode: h.code, Severity: h.sev, Confidence: conf, Subject: sub,
		Message:  fmt.Sprintf("Các nguồn liền nhau gộp thành khối %s được mở %s/%s", ref, pr, label),
		Evidence: aggEvidence(h, label, views), Primary: true, SubjectKey: sk,
	}
}

// aggEvidence dựng evidence: khối, lý do sinh finding, rule góp vào.
func aggEvidence(h aggHit, label string, views []VisitView) []model.Evidence {
	ev := []model.Evidence{
		{Kind: "address", Detail: "khối nguồn gộp: " + h.block.String(), Data: map[string]any{"cidrs": []string{h.block.String()}}},
		{Kind: "note", Detail: "sinh finding vì " + h.reason},
		{Kind: "count", Detail: fmt.Sprintf("%d rule góp vào, port %s", len(uniqueViews(views)), label)},
	}
	role := "merged_from"
	for _, v := range uniqueViews(views) {
		ref := v.ruleRef()
		ev = append(ev, model.Evidence{Kind: "related_rule", Role: &role, Rule: &ref, Detail: "rule góp vào khối"})
	}
	return ev
}

// uniqueViews bỏ Visit trùng (cùng rule) giữ thứ tự.
func uniqueViews(vs []VisitView) []VisitView {
	seen := map[string]bool{}
	var out []VisitView
	for _, v := range vs {
		k := fmt.Sprintf("%p", v.VR.Visit.Rule)
		if !seen[k] {
			seen[k] = true
			out = append(out, v)
		}
	}
	return out
}
