package policy

import (
	"itablev2/engine/internal/model"
	"itablev2/engine/internal/reach"
)

// ReachAware là policy phụ thuộc kết quả reach (D-152): plan ops dùng để biết policy nào cần tính lại khi đổi ruleset.
type ReachAware interface {
	// DependsOnReach cho biết policy dùng reach ở scope ("rule" hoặc "chain").
	DependsOnReach(scope string) bool
}

// ReachData là kết quả reach của một family, tính một lần cho mọi hook.
type ReachData struct {
	Results   []reach.VisitResult
	ByRule    map[*model.Rule]*reach.RuleResult
	Unreached []reach.UnreachedChain
}

// reachHooks là các hook xét khi tính reach.
var reachHooks = []string{"prerouting", "input", "forward", "output", "postrouting"}

// BuildReach tính ReachData cho mọi family có section ruleset runtime dùng được.
func BuildReach(ctx *Context) map[string]*ReachData {
	out := map[string]*ReachData{}
	for _, fam := range []string{"ip", "ip6"} {
		if !statusOK(ctx.In.SectionStatus[RulesetSection(fam)]) {
			continue
		}
		out[fam] = buildFamilyReach(ctx, fam)
	}
	return out
}

// buildFamilyReach gộp kết quả Analyze của từng hook của một family.
func buildFamilyReach(ctx *Context, fam string) *ReachData {
	d := &ReachData{}
	w := ctx.Walkers[fam]
	for _, h := range reachHooks {
		visits, _ := w.Visits(h)
		d.Results = append(d.Results, reach.Analyze(visits, fam)...)
	}
	d.ByRule = reach.ByRule(d.Results)
	d.Unreached = reach.UnreachedChains(ctx.In.Rulesets, fam, d.Results)
	return d
}
