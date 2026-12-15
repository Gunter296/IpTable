package policy

import (
	"sort"
	"strings"

	"itablev2/engine/internal/canon"
	"itablev2/engine/internal/model"
	"itablev2/engine/internal/netset"
	"itablev2/engine/internal/reach"
	"itablev2/engine/internal/walk"
)

// portProps là thuộc tính port của một Visit (spec exposure 5.2).
type portProps struct{ mgmt, allports bool }

// portProps tính mgmt (dport còn tới được giao sensitive_ports của proto) và allports (rule không giới hạn port của tcp/udp, tính theo
// điều kiện hiệu lực: rule mở mọi port vẫn là ALL-PORTS khi rule trước chỉ che một phần port).
func portPropsOf(ctx *Context, vr reach.VisitResult) portProps {
	pp := portProps{allports: effectiveAllPorts(vr)}
	for _, b := range vr.Reach {
		for _, pr := range []string{"tcp", "udp"} {
			if b.Proto.Intersect(reach.Protos(pr)).Empty() {
				continue
			}
			if !b.Ports.Intersect(netset.NewPortSet(ctx.Cfg.SensitiveRanges(pr))).Empty() {
				pp.mgmt = true
			}
		}
	}
	return pp
}

// inputAccepts trả các Visit ACCEPT user/mọi origin, occurrence 1, tới được, nhận kết nối mới, thuộc hook input của family (tính một lần).
func inputAccepts(ctx *Context, fam string) []reach.VisitResult {
	if r, ok := ctx.inAcc[fam]; ok {
		return r
	}
	var out []reach.VisitResult
	if d := ctx.Reach[fam]; d != nil {
		for _, vr := range d.Results {
			r := vr.Visit.Rule
			if r.Verdict.Kind == "accept" && r.Occurrence == 1 && !vr.Reach.Empty() && acceptsNew(r) && rootHook(ctx, fam, vr.Visit) == "input" {
				out = append(out, vr)
			}
		}
	}
	if ctx.inAcc == nil {
		ctx.inAcc = map[string][]reach.VisitResult{}
	}
	ctx.inAcc[fam] = out
	return out
}

// rootHook trả hook của base chain gốc của Visit.
func rootHook(ctx *Context, fam string, v walk.Visit) string {
	root := v.Chain
	if len(v.Path) > 0 {
		if c := ctx.Walkers[fam].Chain(v.Chain.Table, v.Path[0].Chain); c != nil {
			root = c
		}
	}
	return root.HookName()
}

// expHit là một kết luận chấm điểm cho một phần nguồn.
type expHit struct {
	code, part, sev string
	src             netset.PrefixSet
	msg             string
}

// scoreClass áp bảng chấm 5.3 lên một SourceClass và thuộc tính port; exempt=true bỏ BROAD*/ (ngoại lệ ngữ cảnh).
func scoreClass(ctx *Context, fam string, cl SourceClass, pp portProps, exempt bool) []expHit {
	if cl.All {
		return scoreAll(cl, pp)
	}
	var hits []expHit
	hits = append(hits, scorePub(ctx, fam, cl, pp)...)
	if !cl.Fake.Empty() {
		hits = append(hits, expHit{"FAKE-PRIVATE", "fake", "high", cl.Fake, "Dải public thực chất là mạng nội bộ (đã có route) được ACCEPT"})
	}
	if !exempt || pp.allports {
		hits = append(hits, scorePriv(ctx, fam, cl, pp, exempt)...)
	}
	return hits
}

// scoreAll chấm nhánh "mọi nguồn": ANY-MGMT hoặc ALL-PORTS Critical.
func scoreAll(cl SourceClass, pp portProps) []expHit {
	var hits []expHit
	if pp.mgmt {
		hits = append(hits, expHit{"ANY-MGMT", "all", "critical", cl.Src, "Mọi nguồn được ACCEPT vào port quản trị/nhạy cảm"})
	}
	if pp.allports {
		hits = append(hits, expHit{"ALL-PORTS", "all", "critical", cl.Src, "Mọi nguồn được ACCEPT vào mọi port"})
	}
	return hits
}

// scorePub chấm phần public: PUB-MGMT, ALL-PORTS, rồi PUB-WIDE hoặc PUB-SVC theo độ rộng khối.
func scorePub(ctx *Context, fam string, cl SourceClass, pp portProps) []expHit {
	if cl.Pub.Empty() {
		return nil
	}
	var hits []expHit
	if pp.mgmt {
		hits = append(hits, expHit{"PUB-MGMT", "pub", "critical", cl.Pub, "IP public được ACCEPT vào port quản trị/nhạy cảm"})
	}
	if pp.allports {
		hits = append(hits, expHit{"ALL-PORTS", "pub", "critical", cl.Pub, "IP public được ACCEPT vào mọi port"})
	}
	if pp.allports || blockWidth(cl.Pub) < prefixLimit(fam, ctx.Cfg.Thresholds.PubWidePrefix) {
		return append(hits, expHit{"PUB-WIDE", "pub", "high", cl.Pub, "Khối public rộng hoặc không giới hạn port được ACCEPT"})
	}
	return append(hits, expHit{"PUB-SVC", "pub", "medium", cl.Pub, "Khối public hẹp được ACCEPT vào dịch vụ"})
}

// scorePriv chấm phần private: ALL-PORTS High; BROAD-MGMT cho mọi nguồn private vào port quản trị (không xét độ rộng khối);
// BROAD chỉ khi khối rộng (trừ ngoại lệ ngữ cảnh).
func scorePriv(ctx *Context, fam string, cl SourceClass, pp portProps, exempt bool) []expHit {
	if cl.Priv.Empty() {
		return nil
	}
	if pp.allports {
		return []expHit{{"ALL-PORTS", "priv", "high", cl.Priv, "Nguồn private được ACCEPT vào mọi port"}}
	}
	if exempt {
		return nil
	}
	if pp.mgmt {
		return []expHit{{"BROAD-MGMT", "priv", "high", cl.Priv, "Nguồn private được ACCEPT vào port quản trị/nhạy cảm"}}
	}
	if !wideBlock(ctx, fam, cl.Priv) {
		return nil
	}
	return []expHit{{"BROAD", "priv", "medium", cl.Priv, "Khối private rộng được ACCEPT vào dịch vụ"}}
}

// prefixLimit đổi ngưỡng prefix IPv4 sang family: IPv6 cộng 96 để giữ cùng số bit host (/28 → /124).
func prefixLimit(fam string, v4 int) int {
	if fam == "ip6" {
		return v4 + 96
	}
	return v4
}

// wideBlock cho biết khối rộng hơn broad_prefix hoặc có nhiều IP hơn broad_iprange.
func wideBlock(ctx *Context, fam string, s netset.PrefixSet) bool {
	return blockWidth(s) < prefixLimit(fam, ctx.Cfg.Thresholds.BroadPrefix) || addrCount(s) > uint64(ctx.Cfg.Thresholds.BroadIPRange)
}

// contextExempt cho biết Visit nằm trong chain tự sinh (KUBE-*, cali-*, DOCKER*, CNI-*, neutron-*) hoặc nguồn chỉ là docker0 172.17.0.0/16.
func contextExempt(v walk.Visit, s netset.PrefixSet) bool {
	names := []string{v.Chain.Name}
	for _, st := range v.Path {
		names = append(names, st.Chain)
	}
	for _, n := range names {
		for _, p := range []string{"KUBE-", "cali-", "DOCKER", "CNI-", "neutron-"} {
			if strings.HasPrefix(n, p) {
				return true
			}
		}
	}
	return !s.Empty() && mustSet("172.17.0.0/16").Covers(s)
}

// mustSet dựng tập từ CIDR hằng.
func mustSet(cidrs ...string) netset.PrefixSet {
	s, _ := netset.FromStrings(cidrs)
	return s
}

// userOnlyCodes là các mã chỉ áp cho origin_tag = user (D-005).
var userOnlyCodes = map[string]bool{"BROAD-MGMT": true, "BROAD": true, "TUNNEL": true, "BAD-RANGE": true}

// multiPartCodes là các mã có thể có nhiều phần nguồn trên cùng một rule nên finding_key kèm hậu tố part.
var multiPartCodes = map[string]bool{"ALL-PORTS": true, "TUNNEL": true}

// RuleFindingPart như RuleFinding nhưng finding_key kèm `|part=<part>`; SubjectKey giữ nguyên để ghép chính/phụ theo rule (D-036).
func (c *Context) RuleFindingPart(code, severity, confidence string, ch *model.Chain, r *model.Rule, part, msg string, ev []model.Evidence) model.Finding {
	f := c.RuleFinding(code, severity, confidence, ch, r, msg, ev)
	if multiPartCodes[code] && part != "" {
		f.FindingKey = canon.FindingKey(c.In.Server.IP, code, f.SubjectKey+"|part="+part)
	}
	return f
}

// expAgg gom kết luận của một (rule, mã, phần) qua các family (rule `inet` xuất hiện ở cả ip và ip6).
type expAgg struct {
	rule     *model.Rule
	visit    walk.Visit
	pub      *PublishPath
	hit      expHit
	partial  bool
	evidence []model.Evidence
}

// exposureSet là kết quả chấm của mọi policy phơi lộ, tính một lần cho mỗi Context.
type exposureSet struct{ byCode map[string][]model.Finding }

// exposureOf tính (một lần) và trả kết quả chấm phơi lộ của Context.
func exposureOf(ctx *Context) *exposureSet {
	if ctx.expo != nil {
		return ctx.expo
	}
	aggs := map[string]*expAgg{}
	var order []string
	for _, fam := range activeFamilies(ctx) {
		for _, vr := range inputAccepts(ctx, fam) {
			order = collectHits(ctx, fam, vr, aggs, order)
		}
		order = publishHits(ctx, fam, aggs, order)
	}
	ex := &exposureSet{byCode: map[string][]model.Finding{}}
	for _, k := range order {
		a := aggs[k]
		conf := "full"
		if a.partial {
			conf = "partial"
		}
		f := a.finding(ctx, conf)
		ex.byCode[a.hit.code] = append(ex.byCode[a.hit.code], f)
	}
	ctx.expo = ex
	return ex
}

// collectHits chấm một Visit và cộng các kết luận vào aggs (giữ mức cao hơn khi cùng khoá).
func collectHits(ctx *Context, fam string, vr reach.VisitResult, aggs map[string]*expAgg, order []string) []string {
	cl := ClassifySource(ctx, fam, vr)
	if cl.Empty() {
		return order
	}
	pp := portPropsOf(ctx, vr)
	exempt := contextExempt(vr.Visit, cl.Src)
	for _, h := range scoreClass(ctx, fam, cl, pp, exempt) {
		if userOnlyCodes[h.code] && vr.Visit.Rule.OriginTag != "user" {
			continue
		}
		key := ruleHitKey(vr.Visit, h)
		a := aggs[key]
		if a == nil {
			a = &expAgg{rule: vr.Visit.Rule, visit: vr.Visit, hit: h}
			aggs[key], order = a, append(order, key)
		} else if sevRank(h.sev) > sevRank(a.hit.sev) {
			a.hit.sev = h.sev
		}
		a.partial = a.partial || cl.Partial || pathConfidence(vr.Visit, "full") == "partial"
		a.evidence = append(a.evidence, hitEvidence(ctx, fam, vr.Visit, h, cl)...)
	}
	return order
}

// ruleHitKey là khoá gom: rule (theo chain, fingerprint, occurrence), mã, phần.
func ruleHitKey(v walk.Visit, h expHit) string {
	r := v.Rule
	return v.Chain.Family + "|" + v.Chain.Table + "|" + v.Chain.Name + "|" + r.Fingerprint + "|" + itoa(r.Occurrence) + "|" + h.code + "|" + h.part
}

// partLabel là nhãn tiếng Việt của phần nguồn trong evidence (giữ "CIDR public" của PUB-MGMT cũ).
var partLabel = map[string]string{"pub": "CIDR public", "priv": "CIDR private", "fake": "CIDR public có route nội bộ", "all": "nguồn"}

// hitEvidence dựng evidence: CIDR của phần nguồn ("any" khi mở mọi nguồn), route liên quan (với FAKE-PRIVATE), ghi chú partial.
// Không kèm lệnh jump trên đường đi: chuỗi jump đã hiện ở "Chuỗi Jump tới rule" của trang chi tiết rule.
func hitEvidence(ctx *Context, fam string, v walk.Visit, h expHit, cl SourceClass) []model.Evidence {
	cidrs := h.src.Strings()
	sort.Strings(cidrs)
	d := partLabel[h.part] + ": "
	data := map[string]any{"cidrs": cidrs}
	switch {
	case cl.All:
		// Nguồn của rule là mọi địa chỉ (any): ghi "any", không liệt kê phần bù của dải private/reserved.
		d = "nguồn: any (mọi địa chỉ)"
		data = map[string]any{"cidrs": []string{}, "any": true}
	case cidrs == nil:
		d += "mọi nguồn"
	default:
		d += join(cidrs)
	}
	if h.part != "pub" {
		data["part"] = h.part
	}
	ev := []model.Evidence{{Kind: "address", Detail: d, Data: data}}
	if h.code == "FAKE-PRIVATE" {
		ev = append(ev, routeEvidence(ctx, fam, cl)...)
	}
	for _, n := range cl.Notes {
		ev = append(ev, model.Evidence{Kind: "note", Detail: n})
	}
	return ev
}

// routeEvidence liệt kê route nội bộ giao với phần nguồn (để người xem biết vì sao là FAKE-PRIVATE).
func routeEvidence(ctx *Context, fam string, cl SourceClass) []model.Evidence {
	var ev []model.Evidence
	for _, rt := range ctx.In.Context.Routes {
		pf, ok := routeDst(rt, fam)
		if !ok || cl.Fake.Empty() || cl.Fake.Intersect(netset.FromPrefixesOne(pf)).Empty() {
			continue
		}
		gw := ""
		if rt.Gateway != nil {
			gw = " via " + *rt.Gateway
		}
		ev = append(ev, model.Evidence{Kind: "route", Detail: "route nội bộ " + rt.Table + ": " + pf.String() + gw})
	}
	return ev
}

// exposurePolicy là một policy phơi lộ dùng chung bộ chấm exposureOf (mỗi mã một Policy để Required/OriginScope đúng).
type exposurePolicy struct{ code string }

// newExposurePolicy dựng policy cho mã phơi lộ.
func newExposurePolicy(code string) Policy { return &exposurePolicy{code: code} }

// Code trả mã policy.
func (p *exposurePolicy) Code() string { return p.code }

// Required: FAKE-PRIVATE cần thêm ROUTES (thiếu thì skipped); các mã còn lại chỉ cần ruleset (ROUTES thiếu → partial).
func (p *exposurePolicy) Required() []string {
	if p.code == "FAKE-PRIVATE" {
		return []string{SecRulesetIP, SecRoutes}
	}
	return []string{SecRulesetIP}
}

// OriginScope: BROAD-MGMT và BROAD chỉ áp rule user (D-005); còn lại mọi origin.
func (p *exposurePolicy) OriginScope() []string {
	if userOnlyCodes[p.code] {
		return []string{"user"}
	}
	return nil
}

// DependsOnReach: mọi policy phơi lộ dùng tập nguồn tới được (D-152).
func (p *exposurePolicy) DependsOnReach(string) bool { return true }

// Evaluate trả finding của mã này từ bộ chấm chung.
func (p *exposurePolicy) Evaluate(ctx *Context) []model.Finding {
	out := append([]model.Finding{}, exposureOf(ctx).byCode[p.code]...)
	return out
}

// finding dựng finding của một kết luận gom: theo rule ACCEPT input, hoặc theo cạnh publish.
func (a *expAgg) finding(ctx *Context, conf string) model.Finding {
	ev := dedupEvidence(a.evidence)
	if a.pub != nil {
		return a.pub.Finding(ctx, a.hit.code, a.hit.sev, conf, a.hit.part, a.hit.msg, ev)
	}
	return ctx.RuleFindingPart(a.hit.code, a.hit.sev, conf, a.visit.Chain, a.rule, a.hit.part, a.hit.msg, ev)
}
