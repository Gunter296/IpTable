package policy

import (
	"sort"

	"itablev2/engine/internal/model"
)

// maxDriftEvidence là số evidence tối đa mỗi loại trong một finding DRIFT.
const maxDriftEvidence = 20

// Drift là policy DRIFT: rule đang chạy khác cấu hình lưu, reboot sẽ đổi hành vi (D-047, D-151, D-153).
type Drift struct{}

// Code trả mã policy.
func (*Drift) Code() string { return "DRIFT" }

// Required trả section bắt buộc; điều kiện persistent nằm ở SkipReason.
func (*Drift) Required() []string { return []string{SecRulesetIP} }

// OriginScope: chỉ chain do người dùng đặt (chain docker lệch không báo).
func (*Drift) OriginScope() []string { return []string{"user"} }

// DependsOnReach: DRIFT là so sánh cấu trúc, không dùng reach.
func (*Drift) DependsOnReach(string) bool { return false }

// SkipReason bỏ qua khi cả hai section persistent đều không ở ok/empty (D-249 H6).
func (*Drift) SkipReason(ctx *Context) []model.MissingSection {
	var miss []model.MissingSection
	for _, code := range []string{SecPersistentIPT, SecPersistentNFT} {
		st, ok := ctx.In.SectionStatus[code]
		if !ok {
			st = "absent"
		}
		if statusOK(st) {
			return nil
		}
		miss = append(miss, model.MissingSection{Code: code, Status: st})
	}
	return miss
}

// driftKey ghép chain giữa runtime và persistent.
type driftKey struct{ family, table, name string }

// driftPair là một cặp chain (nil nếu chỉ có một phía).
type driftPair struct {
	key    driftKey
	rt, ps *model.Chain
}

// Evaluate trả một finding mỗi chain lệch có ý nghĩa.
func (p *Drift) Evaluate(ctx *Context) []model.Finding {
	pairs, noSaved := driftPairs(ctx)
	out := []model.Finding{}
	for _, pr := range pairs {
		if f, ok := p.chainFinding(ctx, pr, noSaved); ok {
			out = append(out, f)
		}
	}
	return out
}

// driftPairs ghép chain theo (family, table, name), bỏ chain không do user ở cả hai phía và family persistent không có dữ liệu.
// noSaved=true khi persistent đã thu nhưng không có chain nào (D-047).
func driftPairs(ctx *Context) (pairs []driftPair, noSaved bool) {
	byKey := map[driftKey]*driftPair{}
	var order []driftKey
	add := func(c *model.Chain, runtime bool) {
		k := driftKey{c.Family, c.Table, c.Name}
		pr := byKey[k]
		if pr == nil {
			pr = &driftPair{key: k}
			byKey[k], order = pr, append(order, k)
		}
		if runtime {
			pr.rt = c
		} else {
			pr.ps = c
		}
	}
	psFams := map[string]bool{}
	for i := range ctx.In.PersistentRulesets {
		for j := range ctx.In.PersistentRulesets[i].Chains {
			c := &ctx.In.PersistentRulesets[i].Chains[j]
			psFams[c.Family] = true
			add(c, false)
		}
	}
	noSaved = len(psFams) == 0
	for i := range ctx.In.Rulesets {
		for j := range ctx.In.Rulesets[i].Chains {
			add(&ctx.In.Rulesets[i].Chains[j], true)
		}
	}
	for _, k := range order {
		pr := byKey[k]
		if userSide(pr) && (noSaved || psFams[k.family]) {
			pairs = append(pairs, *pr)
		}
	}
	return pairs, noSaved
}

// userSide cho biết ít nhất một phía của cặp có origin_tag = user.
func userSide(pr *driftPair) bool {
	return (pr.rt != nil && pr.rt.OriginTag == "user") || (pr.ps != nil && pr.ps.OriginTag == "user")
}

// chainFinding so sánh một cặp chain và dựng finding nếu có lệch có ý nghĩa.
func (p *Drift) chainFinding(ctx *Context, pr driftPair, noSaved bool) (model.Finding, bool) {
	var rtRules, psRules []model.Rule
	if pr.rt != nil {
		rtRules = pr.rt.Rules
	}
	if pr.ps != nil {
		psRules = pr.ps.Rules
	}
	added, missing := ruleDiff(rtRules, psRules)
	swaps := Swaps(pr.key.family, rtRules, psRules)
	polEv, looser := policyDiff(pr)
	meaningful := len(added)+len(missing)+len(polEv) > 0 || hasMeaningful(swaps)
	if !meaningful {
		return model.Finding{}, false
	}
	sev := "low"
	if looser {
		sev = "medium"
	}
	subj := pr.rt
	if subj == nil {
		subj = pr.ps
	}
	ev := driftEvidence(pr, added, missing, swaps, polEv, noSaved)
	return ctx.ChainFinding(p.Code(), sev, "full", subj, "Rule đang chạy khác cấu hình lưu: reboot sẽ đổi hành vi", ev), true
}

// hasMeaningful cho biết có cặp đổi chỗ có ý nghĩa.
func hasMeaningful(swaps []SwapPair) bool {
	for _, s := range swaps {
		if s.Meaningful {
			return true
		}
	}
	return false
}

// ruleDiff trả rule chỉ có ở runtime (added) và chỉ có ở persistent (missing).
func ruleDiff(rt, ps []model.Rule) (added, missing []*model.Rule) {
	inPS, inRT := map[string]bool{}, map[string]bool{}
	for i := range ps {
		inPS[ruleKey(&ps[i])] = true
	}
	for i := range rt {
		inRT[ruleKey(&rt[i])] = true
		if !inPS[ruleKey(&rt[i])] {
			added = append(added, &rt[i])
		}
	}
	for i := range ps {
		if !inRT[ruleKey(&ps[i])] {
			missing = append(missing, &ps[i])
		}
	}
	return added, missing
}

// policyDiff so policy hai phía của chain built-in; looser = persistent ACCEPT mà runtime DROP/REJECT (D-151, spec 5.1).
func policyDiff(pr driftPair) (ev []model.Evidence, looser bool) {
	if pr.rt == nil || pr.ps == nil {
		return nil, false
	}
	a, b := pr.rt.PolicyName(), pr.ps.PolicyName()
	if a == b || a == "" || b == "" {
		return nil, false
	}
	looser = b == "ACCEPT" && (a == "DROP" || a == "REJECT")
	return []model.Evidence{{Kind: "note", Detail: "policy runtime " + a + ", persistent " + b,
		Data: map[string]any{"runtime": a, "persistent": b}}}, looser
}

// driftEvidence dựng evidence: rule thêm/mất, cặp đổi chỗ, policy, ghi chú không có cấu hình lưu.
func driftEvidence(pr driftPair, added, missing []*model.Rule, swaps []SwapPair, polEv []model.Evidence, noSaved bool) []model.Evidence {
	var ev []model.Evidence
	if noSaved {
		ev = append(ev, model.Evidence{Kind: "note", Detail: "không có cấu hình lưu"})
	}
	ev = append(ev, ruleEvidence(pr.rt, added, "added", "rule chỉ có ở runtime")...)
	ev = append(ev, ruleEvidence(pr.ps, missing, "missing", "rule chỉ có ở cấu hình lưu")...)
	ev = append(ev, swapEvidence(pr.rt, swaps)...)
	return append(ev, polEv...)
}

// ruleEvidence dựng evidence related_rule cho tối đa maxDriftEvidence rule, kèm số còn lại.
func ruleEvidence(ch *model.Chain, rules []*model.Rule, role, detail string) []model.Evidence {
	var ev []model.Evidence
	for i, r := range rules {
		if i == maxDriftEvidence {
			ev = append(ev, model.Evidence{Kind: "count", Detail: detail + ": còn " + itoa(len(rules)-i) + " rule nữa", Data: map[string]any{"role": role, "more": len(rules) - i}})
			break
		}
		ref, rl := model.RuleRefOf(ch, r), role
		ev = append(ev, model.Evidence{Kind: "related_rule", Role: &rl, Rule: &ref, Detail: detail})
	}
	return ev
}

// swapEvidence dựng evidence cho cặp đổi chỗ: có ý nghĩa trước, vô hại sau; sắp ổn định theo vị trí.
func swapEvidence(ch *model.Chain, swaps []SwapPair) []model.Evidence {
	sort.SliceStable(swaps, func(i, j int) bool { return swaps[i].Meaningful && !swaps[j].Meaningful })
	var ev []model.Evidence
	for i, s := range swaps {
		if i == maxDriftEvidence {
			break
		}
		role, detail := "swapped_harmless", "đổi chỗ, không đổi kết quả"
		if s.Meaningful {
			role, detail = "swapped_meaningful", "đổi chỗ làm đổi kết quả"
		}
		if ch == nil {
			continue
		}
		ra, rb := model.RuleRefOf(ch, s.A), model.RuleRefOf(ch, s.B)
		ev = append(ev, model.Evidence{Kind: "related_rule", Role: &role, Rule: &ra, Detail: detail + " (A)"},
			model.Evidence{Kind: "related_rule", Role: &role, Rule: &rb, Detail: detail + " (B)"})
	}
	return ev
}
