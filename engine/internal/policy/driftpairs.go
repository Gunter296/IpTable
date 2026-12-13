package policy

import (
	"itablev2/engine/internal/model"
	"itablev2/engine/internal/reach"
)

// SwapPair là cặp rule có thứ tự tương đối đảo giữa runtime và persistent (D-153).
type SwapPair struct {
	A, B       *model.Rule
	Meaningful bool
}

// ruleKey định danh rule giữa hai phía: fingerprint + occurrence (D-013, D-016).
func ruleKey(r *model.Rule) string { return r.Fingerprint + "#" + itoa(r.Occurrence) }

// actionClass phân loại action để so "khác action": A accept, D drop/reject, R return, J jump/goto, rỗng nếu không kết thúc.
func actionClass(r *model.Rule) string {
	switch r.Verdict.Kind {
	case "accept":
		return "A"
	case "drop", "reject":
		return "D"
	case "return":
		return "R"
	case "jump", "goto":
		return "J"
	}
	return ""
}

// swapMeaningful cho biết đổi chỗ hai rule làm đổi kết quả: khác action và giao nhau (không xác định được giao → coi là giao).
func swapMeaningful(family string, a, b *model.Rule) bool {
	ca, cb := actionClass(a), actionClass(b)
	if ca == "" || cb == "" || ca == cb {
		return false
	}
	if a.MatchPrecision != "exact" || b.MatchPrecision != "exact" {
		return true
	}
	return !reach.FromRule(a, family).Intersect(reach.FromRule(b, family)).Empty()
}

// Swaps trả mọi cặp rule có ở cả hai phía mà thứ tự tương đối đảo, kèm cờ có ý nghĩa; O(n²) trên số rule chung.
func Swaps(family string, rt, ps []model.Rule) []SwapPair {
	pidx := map[string]int{}
	for i := range ps {
		pidx[ruleKey(&ps[i])] = i
	}
	var common []*model.Rule
	var order []int
	for i := range rt {
		if p, ok := pidx[ruleKey(&rt[i])]; ok {
			common, order = append(common, &rt[i]), append(order, p)
		}
	}
	var out []SwapPair
	for i := 0; i < len(common); i++ {
		for j := i + 1; j < len(common); j++ {
			if order[i] > order[j] {
				out = append(out, SwapPair{A: common[i], B: common[j], Meaningful: swapMeaningful(family, common[i], common[j])})
			}
		}
	}
	return out
}

// MeaningfulSwaps trả các cặp đổi chỗ có ý nghĩa (D-153).
func MeaningfulSwaps(family string, rt, ps []model.Rule) []SwapPair {
	var out []SwapPair
	for _, s := range Swaps(family, rt, ps) {
		if s.Meaningful {
			out = append(out, s)
		}
	}
	return out
}
