package policy

import (
	"fmt"
	"strings"

	"itablev2/engine/internal/model"
	"itablev2/engine/internal/reach"
	"itablev2/engine/internal/walk"
)

// Shadowed là policy SHADOWED: rule bị che kín bởi rule đứng trước có action ngược (D-136, D-140).
type Shadowed struct{}

// Code trả mã policy.
func (*Shadowed) Code() string { return "SHADOWED" }

// Required trả section bắt buộc.
func (*Shadowed) Required() []string { return []string{SecRulesetIP} }

// OriginScope: chỉ rule do người dùng đặt.
func (*Shadowed) OriginScope() []string { return []string{"user"} }

// DependsOnReach: SHADOWED luôn dùng reach.
func (*Shadowed) DependsOnReach(string) bool { return true }

// Evaluate trả các finding SHADOWED.
func (p *Shadowed) Evaluate(ctx *Context) []model.Finding { return relationsOf(ctx).byCode[p.Code()] }

// Redundant là policy REDUNDANT: rule bị che cùng action, hoặc chain không bao giờ được vào.
type Redundant struct{}

// Code trả mã policy.
func (*Redundant) Code() string { return "REDUNDANT" }

// Required trả section bắt buộc.
func (*Redundant) Required() []string { return []string{SecRulesetIP} }

// OriginScope: chỉ rule do người dùng đặt.
func (*Redundant) OriginScope() []string { return []string{"user"} }

// DependsOnReach: scope chain chỉ phụ thuộc cấu trúc jump, không phụ thuộc che điều kiện.
func (*Redundant) DependsOnReach(scope string) bool { return scope != "chain" }

// Evaluate trả các finding REDUNDANT.
func (p *Redundant) Evaluate(ctx *Context) []model.Finding { return relationsOf(ctx).byCode[p.Code()] }

// DeadAfterDrop là policy DEAD-AFTER-DROP: rule đứng sau DROP/REJECT tổng quát cùng chain (D-040, D-140).
type DeadAfterDrop struct{}

// Code trả mã policy.
func (*DeadAfterDrop) Code() string { return "DEAD-AFTER-DROP" }

// Required trả section bắt buộc.
func (*DeadAfterDrop) Required() []string { return []string{SecRulesetIP} }

// OriginScope: chỉ rule do người dùng đặt.
func (*DeadAfterDrop) OriginScope() []string { return []string{"user"} }

// DependsOnReach: DEAD-AFTER-DROP luôn dùng reach.
func (*DeadAfterDrop) DependsOnReach(string) bool { return true }

// Evaluate trả các finding DEAD-AFTER-DROP.
func (p *DeadAfterDrop) Evaluate(ctx *Context) []model.Finding {
	return relationsOf(ctx).byCode[p.Code()]
}

// relEntry gom finding của một đối tượng (rule hoặc chain) qua các family; inet xuất hiện ở cả hai.
type relEntry struct {
	visited  int
	findings []model.Finding
}

// relations là kết quả phân loại của cả ba policy, tính một lần cho mỗi Context.
type relations struct {
	ctx     *Context
	owner   map[*model.Rule]*model.Chain
	entries map[any]*relEntry
	order   []any
	byCode  map[string][]model.Finding
}

// relationsOf tính (một lần) và trả kết quả quan hệ rule của Context.
func relationsOf(ctx *Context) *relations {
	if ctx.rel != nil {
		return ctx.rel
	}
	rc := &relations{ctx: ctx, owner: map[*model.Rule]*model.Chain{}, entries: map[any]*relEntry{}, byCode: map[string][]model.Finding{}}
	for i := range ctx.In.Rulesets {
		for j := range ctx.In.Rulesets[i].Chains {
			c := &ctx.In.Rulesets[i].Chains[j]
			for k := range c.Rules {
				rc.owner[&c.Rules[k]] = c
			}
		}
	}
	rc.run()
	ctx.rel = rc
	return rc
}

// run phân loại theo từng family có reach rồi gộp kết quả inet.
func (rc *relations) run() {
	for _, fam := range []string{"ip", "ip6"} {
		d := rc.ctx.Reach[fam]
		if d == nil {
			continue
		}
		rc.family(fam, d)
	}
	for _, key := range rc.order {
		e := rc.entries[key]
		if len(e.findings) > 0 && len(e.findings) == e.visited {
			rc.byCode[e.findings[0].PolicyCode] = append(rc.byCode[e.findings[0].PolicyCode], e.findings[0])
		}
	}
}

// family phân loại mọi chain của family: chain không được vào, rồi từng rule của chain còn lại.
func (rc *relations) family(fam string, d *ReachData) {
	unreached := map[*model.Chain]reach.UnreachedChain{}
	for _, u := range d.Unreached {
		if c := rc.ctx.Walkers[fam].Chain(u.Table, u.Chain); c != nil {
			unreached[c] = u
		}
	}
	for _, c := range rc.chainsOf(fam) {
		if u, bad := unreached[c]; bad {
			rc.record(c, true, rc.chainFinding(c, u))
			continue
		}
		rc.rules(c, d)
	}
}

// chainsOf liệt kê chain của family (gồm inet) theo thứ tự ruleset.
func (rc *relations) chainsOf(fam string) []*model.Chain {
	var out []*model.Chain
	for i := range rc.ctx.In.Rulesets {
		for j := range rc.ctx.In.Rulesets[i].Chains {
			if c := &rc.ctx.In.Rulesets[i].Chains[j]; c.Family == fam || c.Family == "inet" {
				out = append(out, c)
			}
		}
	}
	return out
}

// record ghi một lần xét đối tượng key; f == nil nghĩa là xét nhưng không có finding.
func (rc *relations) record(key any, visited bool, f *model.Finding) {
	e := rc.entries[key]
	if e == nil {
		e = &relEntry{}
		rc.entries[key] = e
		rc.order = append(rc.order, key)
	}
	if visited {
		e.visited++
	}
	if f != nil {
		e.findings = append(e.findings, *f)
	}
}

// rules phân loại từng rule user (occurrence 1) của chain đã được vào.
func (rc *relations) rules(c *model.Chain, d *ReachData) {
	for i := range c.Rules {
		r := &c.Rules[i]
		if r.OriginTag != "user" || r.Occurrence != 1 {
			continue
		}
		if f := rc.deadAfterDrop(c, i); f != nil {
			rc.record(r, true, f)
			continue
		}
		rr := d.ByRule[r]
		if rr == nil {
			continue
		}
		rc.record(r, true, rc.ruleFinding(c, r, rr))
	}
}

// deadAfterDrop trả finding nếu trước rule thứ i cùng chain có DROP/REJECT không điều kiện (D-040).
func (rc *relations) deadAfterDrop(c *model.Chain, i int) *model.Finding {
	for j := 0; j < i; j++ {
		p := &c.Rules[j]
		if (p.Verdict.Kind == "drop" || p.Verdict.Kind == "reject") && unconditional(p) {
			ev := []model.Evidence{rc.ruleEv("catch_all_drop", p)}
			f := rc.ctx.RuleFinding("DEAD-AFTER-DROP", rc.ctx.Cfg.SeverityFor("DEAD-AFTER-DROP", ""), rc.confidence(c, &c.Rules[i], nil),
				c, &c.Rules[i], "Rule đứng sau DROP/REJECT tổng quát nên không bao giờ được áp dụng", ev)
			return &f
		}
	}
	return nil
}

// ruleFinding phân loại rule theo spec 5.3 bước 3-4: SHADOWED, REDUNDANT hoặc không có.
func (rc *relations) ruleFinding(c *model.Chain, r *model.Rule, rr *reach.RuleResult) *model.Finding {
	if !rr.CoveredAll {
		return nil
	}
	code, dir := "REDUNDANT", ""
	msg := "Rule bị che hoàn toàn bởi rule đứng trước (cùng tác dụng)"
	if rr.AnyOppositeAction && hasAction(r) {
		code, dir = "SHADOWED", "allowed_rule_ineffective"
		if r.Verdict.Kind != "accept" {
			dir = "blocked_rule_ineffective"
		}
		msg = "Rule bị che hoàn toàn bởi rule đứng trước có action ngược nên không có tác dụng"
	}
	f := rc.ctx.RuleFinding(code, rc.ctx.Cfg.SeverityFor(code, dir), rc.confidence(c, r, rr), c, r, msg, rc.coverEvidence(rr))
	return &f
}

// hasAction cho biết rule có action accept/drop/reject.
func hasAction(r *model.Rule) bool {
	switch r.Verdict.Kind {
	case "accept", "drop", "reject":
		return true
	}
	return false
}

// confidence trả partial khi có return trên đường, rule over_approx hoặc bảng capture thiếu.
func (rc *relations) confidence(c *model.Chain, r *model.Rule, rr *reach.RuleResult) string {
	if (rr != nil && rr.HasReturn) || r.MatchPrecision == "over_approx" || rc.ctx.TableIncomplete(c.Family, c.Table) {
		return "partial"
	}
	return "full"
}

// coverEvidence dựng evidence rule che, đường jump và rule chặn do điều kiện jump.
func (rc *relations) coverEvidence(rr *reach.RuleResult) []model.Evidence {
	p := rr.Paths[0]
	for _, v := range rr.Paths {
		if v.Covered {
			p = v
			break
		}
	}
	ev := []model.Evidence{}
	for i, cv := range p.Covers {
		role := "covered_by"
		if i == 0 {
			role = "primary_cover"
		}
		ev = append(ev, rc.ruleEv(role, cv))
	}
	if rr.NoReachByJumpAll && p.JumpRule != nil {
		ev = append(ev, rc.ruleEv("unreachable_by_jump", p.JumpRule))
	}
	if len(p.Visit.Path) > 0 {
		ev = append(ev, model.Evidence{Kind: "note", Role: strp("jump_path"), Detail: pathString(p.Visit)})
	}
	return ev
}

// pathString nối đường jump dạng CHAIN:position > ... > CHAIN đích.
func pathString(v walk.Visit) string {
	parts := make([]string, 0, len(v.Path)+1)
	for _, s := range v.Path {
		parts = append(parts, fmt.Sprintf("%s:%d", s.Chain, s.Position))
	}
	parts = append(parts, v.Chain.Name)
	return strings.Join(parts, " > ")
}

// ruleEv dựng evidence related_rule tham chiếu rule với vai trò role.
func (rc *relations) ruleEv(role string, r *model.Rule) model.Evidence {
	ev := model.Evidence{Kind: "related_rule", Role: strp(role), Detail: r.Raw}
	if c := rc.owner[r]; c != nil {
		ref := model.RuleRefOf(c, r)
		ev.Rule = &ref
	}
	return ev
}

// chainFinding dựng finding REDUNDANT scope chain cho chain không bao giờ được vào.
func (rc *relations) chainFinding(c *model.Chain, u reach.UnreachedChain) *model.Finding {
	ev := []model.Evidence{{Kind: "note", Role: strp("chain_unreached"), Detail: u.Reason,
		Data: map[string]any{"rule_count": u.RuleCount, "via": len(u.Via)}}}
	for _, r := range u.Via {
		ev = append(ev, rc.ruleEv("related_rule", r))
	}
	f := rc.ctx.ChainFinding("REDUNDANT", rc.ctx.Cfg.SeverityFor("REDUNDANT", ""), chainConfidence(rc.ctx, c),
		c, "Chain không bao giờ được vào nên mọi rule trong chain vô tác dụng", ev)
	return &f
}

// chainConfidence trả partial khi bảng của chain bị capture thiếu.
func chainConfidence(ctx *Context, c *model.Chain) string {
	if ctx.TableIncomplete(c.Family, c.Table) {
		return "partial"
	}
	return "full"
}
