package reach

import (
	"sort"

	"itablev2/engine/internal/model"
	"itablev2/engine/internal/walk"
)

// Lý do chain không bao giờ được vào (spec 5.3, D-135).
const (
	ReasonNoReference   = "no_reference"
	ReasonOnlyFromDead  = "only_from_unreached"
	ReasonAllJumpsDead  = "all_jumps_dead"
	maxFixedPointRounds = 1000
)

// UnreachedChain là chain user không bao giờ được vào.
type UnreachedChain struct {
	Family, Table, Chain string
	Reason               string
	RuleCount            int
	// Via là các lệnh jump/goto liên quan; ViaChains là chain chứa từng lệnh (song song với Via).
	Via       []*model.Rule
	ViaChains []*model.Chain
}

// jumpRef là một lệnh jump/goto trong ruleset trỏ tới chain đích.
type jumpRef struct {
	chain *model.Chain
	rule  *model.Rule
}

// UnreachedChains tìm chain user không bao giờ được vào trong family (kết quả Analyze của mọi hook).
func UnreachedChains(rs []model.Ruleset, family string, results []VisitResult) []UnreachedChain {
	w := walk.NewWalker(rs, family)
	refs := collectRefs(rs, family, w)
	live := liveJumps(results)
	entered := enteredChains(rs, family, refs, live)
	var out []UnreachedChain
	for _, c := range familyChains(rs, family) {
		if c.Builtin || c.OriginTag != "user" || entered[c] {
			continue
		}
		out = append(out, classify(c, refs[c], live, entered))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Table+out[i].Chain < out[j].Table+out[j].Chain })
	return out
}

// familyChains liệt kê chain thuộc family (gồm inet, D-149).
func familyChains(rs []model.Ruleset, family string) []*model.Chain {
	var out []*model.Chain
	for i := range rs {
		for j := range rs[i].Chains {
			if c := &rs[i].Chains[j]; c.Family == family || c.Family == "inet" {
				out = append(out, c)
			}
		}
	}
	return out
}

// collectRefs gom lệnh jump/goto theo chain đích.
func collectRefs(rs []model.Ruleset, family string, w *walk.Walker) map[*model.Chain][]jumpRef {
	refs := map[*model.Chain][]jumpRef{}
	for _, c := range familyChains(rs, family) {
		for i := range c.Rules {
			r := &c.Rules[i]
			if k := r.Verdict.Kind; k != "jump" && k != "goto" {
				continue
			}
			if t := w.Chain(c.Table, r.Verdict.TargetName()); t != nil {
				refs[t] = append(refs[t], jumpRef{chain: c, rule: r})
			}
		}
	}
	return refs
}

// liveJumps trả tập lệnh jump/goto có ít nhất một đường đi với Reach không rỗng.
func liveJumps(results []VisitResult) map[*model.Rule]bool {
	live := map[*model.Rule]bool{}
	for _, v := range results {
		if k := v.Visit.Rule.Verdict.Kind; (k == "jump" || k == "goto") && !v.Reach.Empty() {
			live[v.Visit.Rule] = true
		}
	}
	return live
}

// enteredChains tính tập chain được vào bằng điểm cố định, xuất phát từ base chain.
func enteredChains(rs []model.Ruleset, family string, refs map[*model.Chain][]jumpRef, live map[*model.Rule]bool) map[*model.Chain]bool {
	entered := map[*model.Chain]bool{}
	for _, c := range familyChains(rs, family) {
		if c.Builtin {
			entered[c] = true
		}
	}
	for round := 0; round < maxFixedPointRounds; round++ {
		changed := false
		for target, rl := range refs {
			if entered[target] {
				continue
			}
			for _, r := range rl {
				if entered[r.chain] && live[r.rule] {
					entered[target], changed = true, true
					break
				}
			}
		}
		if !changed {
			break
		}
	}
	return entered
}

// classify xác định lý do và lệnh jump liên quan của chain không được vào.
func classify(c *model.Chain, refs []jumpRef, live map[*model.Rule]bool, entered map[*model.Chain]bool) UnreachedChain {
	u := UnreachedChain{Family: c.Family, Table: c.Table, Chain: c.Name, RuleCount: len(c.Rules)}
	var dead []jumpRef
	for _, r := range refs {
		if entered[r.chain] {
			dead = append(dead, r)
		}
	}
	switch {
	case len(refs) == 0:
		u.Reason = ReasonNoReference
	case len(dead) == 0:
		u.Reason, dead = ReasonOnlyFromDead, refs
	default:
		u.Reason = ReasonAllJumpsDead
	}
	for _, r := range dead {
		u.Via, u.ViaChains = append(u.Via, r.rule), append(u.ViaChains, r.chain)
	}
	return u
}
