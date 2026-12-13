package reach

import (
	"itablev2/engine/internal/model"
	"itablev2/engine/internal/walk"
)

// VisitResult là kết quả che cộng dồn của một Visit.
type VisitResult struct {
	Visit walk.Visit
	// Effective là điều kiện rule giao với điều kiện các lệnh jump trên đường đi.
	Effective Space
	// Reach là phần Effective chưa bị rule đứng trước xử lý.
	Reach Space
	// Covered: Effective không rỗng nhưng Reach rỗng.
	Covered bool
	// Covers là tập rule che ít nhất (chọn tham lam theo thứ tự đánh giá, D-138).
	Covers    []*model.Rule
	HasReturn bool
	// NoReachByJump: Effective rỗng trong khi điều kiện riêng của rule không rỗng.
	NoReachByJump bool
	JumpRule      *model.Rule
}

// frameKey định danh một lần vào chain (chain + lệnh jump đã vào nó).
type frameKey struct {
	chain *model.Chain
	jump  *model.Rule
}

// frame là khung một lần vào chain; RETURN chỉ có hiệu lực khi khung còn active.
type frame struct {
	key    frameKey
	active bool
}

// entry là phần gói tin đã được một rule kết thúc (hoặc RETURN) xử lý.
type entry struct {
	rule  *model.Rule
	jumps []*model.Rule
	box   Box
	final bool
	ret   bool
	frame *frame
}

// analyzer giữ trạng thái duyệt một family.
type analyzer struct {
	family  string
	spaces  map[*model.Rule]Space
	entries []entry
	frames  []*frame
	base    *model.Chain
}

// Analyze tính che cộng dồn cho từng Visit (cùng thứ tự visits), spec 5.2.
func Analyze(visits []walk.Visit, family string) []VisitResult {
	a := &analyzer{family: family, spaces: map[*model.Rule]Space{}}
	out := make([]VisitResult, len(visits))
	for i, v := range visits {
		a.enter(v)
		out[i] = a.analyzeVisit(v)
		a.record(v, out[i].Reach)
	}
	return out
}

// space trả (và nhớ) điều kiện (src, proto, dport) của rule.
func (a *analyzer) space(r *model.Rule) Space {
	s, ok := a.spaces[r]
	if !ok {
		s = FromRule(r, a.family)
		a.spaces[r] = s
	}
	return s
}

// enter cập nhật khung chain và ranh giới base chain trước khi xử lý Visit.
func (a *analyzer) enter(v walk.Visit) {
	d := len(v.Path)
	if d == 0 && v.Chain != a.base {
		a.newBase(v.Chain)
	}
	key := frameKey{chain: v.Chain}
	if n := len(v.Jumps); n > 0 {
		key.jump = v.Jumps[n-1]
	}
	if len(a.frames) > d && a.frames[d].key == key {
		a.popTo(d + 1)
		return
	}
	a.popTo(d)
	a.frames = append(a.frames, &frame{key: key, active: true})
}

// popTo bỏ các khung từ vị trí n trở đi.
func (a *analyzer) popTo(n int) {
	for len(a.frames) > n {
		a.frames[len(a.frames)-1].active = false
		a.frames = a.frames[:len(a.frames)-1]
	}
}

// newBase bắt đầu base chain mới: chỉ DROP/REJECT còn hiệu lực (ACCEPT chỉ kết thúc base chain của nó).
func (a *analyzer) newBase(c *model.Chain) {
	a.popTo(0)
	kept := a.entries[:0]
	for _, e := range a.entries {
		if e.final {
			kept = append(kept, e)
		}
	}
	a.entries, a.base = kept, c
}

// effective giao điều kiện rule với điều kiện các lệnh jump trên đường đi.
func (a *analyzer) effective(v walk.Visit) Space {
	s := a.space(v.Rule)
	for _, j := range v.Jumps {
		s = s.Intersect(a.space(j))
	}
	return s
}

// analyzeVisit tính Effective, Reach và tập che của một Visit.
func (a *analyzer) analyzeVisit(v walk.Visit) VisitResult {
	eff := a.effective(v)
	res := VisitResult{Visit: v, Effective: eff, Reach: eff}
	if eff.Empty() {
		res.NoReachByJump, res.JumpRule = a.noReach(v)
		return res
	}
	res.Reach, res.Covers, res.HasReturn = a.subtractEntries(v, eff)
	res.Covered = res.Reach.Empty()
	return res
}

// noReach nhận ra trường hợp điều kiện lệnh jump loại trừ rule (D-037) và trả lệnh jump gây ra.
func (a *analyzer) noReach(v walk.Visit) (bool, *model.Rule) {
	if len(v.Jumps) == 0 || a.space(v.Rule).Empty() {
		return false, nil
	}
	acc := a.space(v.Jumps[0])
	for _, j := range v.Jumps {
		if acc = acc.Intersect(a.space(j)); acc.Empty() {
			return true, j
		}
	}
	return true, v.Jumps[len(v.Jumps)-1]
}

// subtractEntries trừ dần các phần đã xử lý khỏi eff, ghi rule che theo thứ tự.
func (a *analyzer) subtractEntries(v walk.Visit, eff Space) (Space, []*model.Rule, bool) {
	reach := eff
	var covers []*model.Rule
	hasRet := false
	for i := range a.entries {
		e := &a.entries[i]
		if e.rule == v.Rule || (e.frame != nil && !e.frame.active) || !overlaps(reach, e.box) || !sideOK(e, v) {
			continue
		}
		reach = reach.Subtract(Space{e.box})
		covers = appendUnique(covers, e.rule)
		hasRet = hasRet || e.ret
		if reach.Empty() {
			break
		}
	}
	return reach, covers, hasRet
}

// overlaps cho biết hộp giao với một hộp nào đó của không gian.
func overlaps(s Space, b Box) bool {
	for _, x := range s {
		if !x.Disjoint(b) {
			return true
		}
	}
	return false
}

// sideOK kiểm điều kiện phụ của rule xử lý (và các lệnh jump của nó) bao trùm rule v.
func sideOK(e *entry, v walk.Visit) bool {
	if !SideCovers(e.rule, v.Rule) {
		return false
	}
	for _, j := range e.jumps {
		if !containsRule(v.Jumps, j) && !SideCovers(j, v.Rule) {
			return false
		}
	}
	return true
}

// containsRule cho biết danh sách có rule (so con trỏ).
func containsRule(l []*model.Rule, r *model.Rule) bool {
	for _, x := range l {
		if x == r {
			return true
		}
	}
	return false
}

// appendUnique thêm rule nếu chưa có.
func appendUnique(l []*model.Rule, r *model.Rule) []*model.Rule {
	if containsRule(l, r) {
		return l
	}
	return append(l, r)
}

// record ghi phần reach của rule kết thúc/RETURN vào danh sách đã xử lý, nếu rule dùng được để che.
func (a *analyzer) record(v walk.Visit, reach Space) {
	kind := v.Rule.Verdict.Kind
	switch kind {
	case "accept", "drop", "reject", "return":
	default:
		return
	}
	if reach.Empty() || !usable(v.Rule, v.Jumps) {
		return
	}
	for _, b := range reach {
		e := entry{rule: v.Rule, jumps: v.Jumps, box: b, final: kind == "drop" || kind == "reject", ret: kind == "return"}
		if e.ret {
			e.frame = a.frames[len(v.Path)]
		}
		a.entries = append(a.entries, e)
	}
}

// usable cho biết rule (và lệnh jump trên đường đi) đủ chính xác để dùng làm rule che (spec 5.1).
func usable(r *model.Rule, jumps []*model.Rule) bool {
	if r.Occurrence > 1 || !exactCond(r) {
		return false
	}
	for _, j := range jumps {
		if !exactCond(j) {
			return false
		}
	}
	return true
}

// exactCond cho biết điều kiện (src, proto, dport) của rule được mô hình hoá chính xác.
func exactCond(r *model.Rule) bool {
	m := &r.Match
	return r.MatchPrecision == "exact" && !m.SrcNeg && !m.PortNeg && m.SrcSet == nil && m.SrcRangeRaw == nil
}
