package reach

import "itablev2/engine/internal/model"

// RuleResult gộp kết quả của một rule trên mọi đường đi tới nó.
type RuleResult struct {
	Rule  *model.Rule
	Paths []VisitResult
	// CoveredAll: mọi đường đều bị che kín hoặc không tới được do điều kiện jump (D-037).
	CoveredAll bool
	// AnyOppositeAction: trên đường nào đó tập che có rule ngược action (D-140).
	AnyOppositeAction bool
	HasReturn         bool
	NoReachByJumpAll  bool
}

// ByRule gộp kết quả theo rule (khoá là con trỏ rule trong ruleset).
func ByRule(results []VisitResult) map[*model.Rule]*RuleResult {
	out := map[*model.Rule]*RuleResult{}
	for _, v := range results {
		rr := out[v.Visit.Rule]
		if rr == nil {
			rr = &RuleResult{Rule: v.Visit.Rule, CoveredAll: true, NoReachByJumpAll: true}
			out[v.Visit.Rule] = rr
		}
		rr.add(v)
	}
	return out
}

// add cộng một đường đi vào kết quả của rule.
func (rr *RuleResult) add(v VisitResult) {
	rr.Paths = append(rr.Paths, v)
	rr.CoveredAll = rr.CoveredAll && (v.Covered || v.NoReachByJump)
	rr.NoReachByJumpAll = rr.NoReachByJumpAll && v.NoReachByJump
	rr.HasReturn = rr.HasReturn || v.HasReturn
	for _, c := range v.Covers {
		if Opposite(c, rr.Rule) {
			rr.AnyOppositeAction = true
		}
	}
}

// Opposite cho biết hai rule có action ngược nhau (ACCEPT ↔ DROP/REJECT); RETURN và loại khác không tính.
func Opposite(a, b *model.Rule) bool {
	pa, pb := polarity(a), polarity(b)
	return pa != 0 && pb != 0 && pa != pb
}

// polarity trả +1 cho accept, -1 cho drop/reject, 0 cho loại khác.
func polarity(r *model.Rule) int {
	switch r.Verdict.Kind {
	case "accept":
		return 1
	case "drop", "reject":
		return -1
	}
	return 0
}
