package policy

import (
	"itablev2/engine/internal/model"
	"itablev2/engine/internal/walk"
)

// fwdHit là một rule ACCEPT do người dùng đặt, tới được trong hook forward, gom qua các family (rule `inet` xuất hiện ở cả hai).
type fwdHit struct {
	rule   *model.Rule
	visits map[string]walk.Visit
	fams   []string
}

// forwardAccepts liệt kê rule ACCEPT user, occurrence 1, tới được ở FORWARD theo thứ tự xuất hiện.
func forwardAccepts(ctx *Context) []*fwdHit {
	byRule := map[*model.Rule]*fwdHit{}
	var order []*fwdHit
	for _, fam := range activeFamilies(ctx) {
		for _, vr := range ForwardResults(ctx, fam) {
			r := vr.Visit.Rule
			if r.Verdict.Kind != "accept" || r.OriginTag != "user" || r.Occurrence != 1 || vr.Reach.Empty() || nonFilterTables[vr.Visit.Chain.Table] {
				continue
			}
			h := byRule[r]
			if h == nil {
				h = &fwdHit{rule: r, visits: map[string]walk.Visit{}}
				byRule[r], order = h, append(order, h)
			}
			h.visits[fam], h.fams = vr.Visit, append(h.fams, fam)
		}
	}
	return order
}

// sevRank xếp hạng severity chữ thường để chọn mức cao hơn.
func sevRank(s string) int {
	return map[string]int{"info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}[s]
}

// maxSev trả severity cao hơn trong hai mức.
func maxSev(a, b string) string {
	if sevRank(b) > sevRank(a) {
		return b
	}
	return a
}

// jumpEvidence liệt kê các lệnh jump trên đường đi của Visit thành evidence related_rule.
func jumpEvidence(ctx *Context, fam string, v walk.Visit) []model.Evidence {
	var ev []model.Evidence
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

// forwardNote dựng evidence ghi giá trị chuyển tiếp của family (hoặc "unknown" khi sysctl null).
func forwardNote(ctx *Context, fam string) model.Evidence {
	key := "ip_forward"
	if fam == "ip6" {
		key = "ipv6_forward"
	}
	on, known := ForwardEnabled(ctx, fam)
	switch {
	case !known:
		return model.Evidence{Kind: "note", Detail: key + ": unknown"}
	case on:
		return model.Evidence{Kind: "note", Detail: key + ": 1"}
	}
	return model.Evidence{Kind: "note", Detail: key + ": 0"}
}

// forwardSeverity trả mức của FORWARD-OPEN theo family: Low khi chuyển tiếp tắt, ngược lại Medium.
func forwardSeverity(ctx *Context, fam string) string {
	if on, known := ForwardEnabled(ctx, fam); known && !on {
		return "low"
	}
	return "medium"
}

// ForwardOpen là policy FORWARD-OPEN: host chuyển tiếp gói mà không lọc (D-143, D-147).
type ForwardOpen struct{}

// Code trả mã policy.
func (*ForwardOpen) Code() string { return "FORWARD-OPEN" }

// Required trả section bắt buộc; sysctl và processes chỉ làm evidence.
func (*ForwardOpen) Required() []string { return []string{SecRulesetIP} }

// OriginScope: nhánh rule chỉ xét rule user; nhánh chain xét base chain mọi origin nên khai nil và tự lọc trong nhánh rule.
func (*ForwardOpen) OriginScope() []string { return nil }

// DependsOnReach: nhánh chain chỉ phụ thuộc cấu trúc; nhánh rule dùng reach.
func (*ForwardOpen) DependsOnReach(scope string) bool { return scope != "chain" }

// Evaluate sinh finding nhánh chain rồi nhánh rule.
func (p *ForwardOpen) Evaluate(ctx *Context) []model.Finding {
	out := p.chainFindings(ctx)
	out = append(out, p.ruleFindings(ctx)...)
	return out
}

// chainFindings trả finding khi mọi base chain forward của family không có DROP/REJECT tổng quát (nhánh A).
func (p *ForwardOpen) chainFindings(ctx *Context) []model.Finding {
	type agg struct {
		ch  *model.Chain
		sev string
		ev  []model.Evidence
	}
	byChain := map[*model.Chain]*agg{}
	var order []*agg
	for _, fam := range activeFamilies(ctx) {
		bases := forwardBases(ctx, fam)
		if len(bases) == 0 || anyPasses(bases) {
			continue
		}
		ch := pickChain(bases)
		sev, ev := p.chainSeverity(ctx, fam, ch)
		a := byChain[ch]
		if a == nil {
			a = &agg{ch: ch}
			byChain[ch], order = a, append(order, a)
		}
		a.sev, a.ev = maxSev(a.sev, sev), append(a.ev, ev...)
	}
	out := []model.Finding{}
	for _, a := range order {
		out = append(out, ctx.ChainFinding(p.Code(), a.sev, "full", a.ch, "Chain FORWARD cho chuyển tiếp mà không có DROP/REJECT tổng quát ở cuối", a.ev))
	}
	return out
}

// anyPasses cho biết có base chain đạt điều kiện D-040.
func anyPasses(bases []*model.Chain) bool {
	for _, c := range bases {
		if chainPasses(c) {
			return true
		}
	}
	return false
}

// chainSeverity trả mức và evidence của nhánh chain: Low khi forward tắt hoặc host k8s (D-147).
func (p *ForwardOpen) chainSeverity(ctx *Context, fam string, ch *model.Chain) (string, []model.Evidence) {
	sev := forwardSeverity(ctx, fam)
	ev := []model.Evidence{forwardNote(ctx, fam)}
	if IsK8sHost(ctx, fam) {
		sev = "low"
		ev = append(ev, model.Evidence{Kind: "note", Detail: "host k8s/Calico: có kubelet hoặc chain KUBE-*/cali-*"})
	}
	if ch.Family == "inet" {
		ev = append(ev, model.Evidence{Kind: "note", Detail: "chain inet: áp cho ip và ip6"})
	}
	return sev, ev
}

// ruleFindings trả finding cho rule ACCEPT không giới hạn nguồn/đích trong FORWARD (nhánh B).
func (p *ForwardOpen) ruleFindings(ctx *Context) []model.Finding {
	out := []model.Finding{}
	for _, h := range forwardAccepts(ctx) {
		sev, conf := "", "full"
		var ev []model.Evidence
		hit := false
		for _, fam := range h.fams {
			v := h.visits[fam]
			if !UnrestrictedAccept(v, ctx.Cfg) {
				continue
			}
			hit = true
			sev = maxSev(sev, forwardSeverity(ctx, fam))
			ev = append(ev, forwardNote(ctx, fam))
			ev = append(ev, jumpEvidence(ctx, fam, v)...)
			conf = pathConfidence(v, conf)
		}
		if hit {
			v := h.visits[h.fams[0]]
			out = append(out, ctx.RuleFinding(p.Code(), sev, conf, v.Chain, h.rule, "Rule ACCEPT trong FORWARD không giới hạn nguồn/đích", dedupEvidence(ev)))
		}
	}
	return out
}

// pathConfidence trả "partial" nếu rule nào trên đường đi không mô hình hoá chính xác (over_approx).
func pathConfidence(v walk.Visit, cur string) string {
	for _, r := range pathRules(v) {
		if r.MatchPrecision != "exact" {
			return "partial"
		}
	}
	return cur
}

// dedupEvidence bỏ evidence trùng (cùng kind, detail) giữ thứ tự, để chain inet không lặp ghi chú hai family giống nhau.
func dedupEvidence(ev []model.Evidence) []model.Evidence {
	seen := map[string]bool{}
	out := []model.Evidence{}
	for _, e := range ev {
		k := e.Kind + "|" + e.Detail
		if e.Rule != nil {
			k += "|" + e.Rule.Fingerprint + "|" + e.Rule.Chain
		}
		if !seen[k] {
			seen[k] = true
			out = append(out, e)
		}
	}
	return out
}

// ForwardLateral là policy FORWARD-LATERAL: ACCEPT -i X -o X không giới hạn, mọi máy cùng bridge nói chuyện tự do (D-144, D-146).
type ForwardLateral struct{}

// Code trả mã policy.
func (*ForwardLateral) Code() string { return "FORWARD-LATERAL" }

// Required trả section bắt buộc; bridge_nf_call_* chỉ làm evidence.
func (*ForwardLateral) Required() []string { return []string{SecRulesetIP} }

// OriginScope: chỉ rule do người dùng đặt (rule Docker tự sinh bị loại, D-145).
func (*ForwardLateral) OriginScope() []string { return []string{"user"} }

// DependsOnReach: luôn dùng reach (rule phải tới được).
func (*ForwardLateral) DependsOnReach(string) bool { return true }

// Evaluate sinh finding cho từng rule ACCEPT cùng interface tới được.
func (p *ForwardLateral) Evaluate(ctx *Context) []model.Finding {
	out := []model.Finding{}
	for _, h := range forwardAccepts(ctx) {
		sev, conf := "", "full"
		var ev []model.Evidence
		for _, fam := range h.fams {
			v := h.visits[fam]
			if !lateralAccept(v) {
				continue
			}
			s, note := bridgeSeverity(ctx, fam)
			sev, conf = maxSev(sev, s), pathConfidence(v, conf)
			ev = append(ev, note)
			ev = append(ev, jumpEvidence(ctx, fam, v)...)
		}
		if sev != "" {
			v := h.visits[h.fams[0]]
			ev = append([]model.Evidence{ifaceEvidence(v)}, ev...)
			out = append(out, ctx.RuleFinding(p.Code(), sev, conf, v.Chain, h.rule, "Rule ACCEPT -i X -o X: máy cùng interface nói chuyện tự do qua host", dedupEvidence(ev)))
		}
	}
	return out
}

// lateralAccept cho biết Visit là ACCEPT cùng interface vào/ra (không phủ định) không giới hạn -s, -d, port.
func lateralAccept(v walk.Visit) bool {
	rs := pathRules(v)
	in, out, neg := ifaces(rs)
	if in == "" || in != out || neg || srcDstRestricted(rs) {
		return false
	}
	for _, r := range rs {
		m := &r.Match
		if m.Sport != nil || m.Dport != nil || m.AnyPort != nil {
			return false
		}
	}
	return true
}

// ifaceEvidence ghi interface của rule lateral.
func ifaceEvidence(v walk.Visit) model.Evidence {
	in, _, _ := ifaces(pathRules(v))
	return model.Evidence{Kind: "note", Detail: "interface: " + in}
}

// bridgeSeverity trả mức theo bridge_nf_call_* của family (D-146) và evidence giá trị.
func bridgeSeverity(ctx *Context, fam string) (string, model.Evidence) {
	key, v := "bridge_nf_call_iptables", ctx.In.Context.Sysctl.BridgeNfCallIptables
	if fam == "ip6" {
		key, v = "bridge_nf_call_ip6tables", ctx.In.Context.Sysctl.BridgeNfCallIp6tables
	}
	switch {
	case v == nil:
		return "high", model.Evidence{Kind: "note", Detail: "br_netfilter: chưa biết"}
	case *v == 0:
		return "low", model.Evidence{Kind: "note", Detail: key + ": 0 — bridge không qua iptables, rule hiện không có tác dụng"}
	}
	return "high", model.Evidence{Kind: "note", Detail: key + ": 1"}
}
