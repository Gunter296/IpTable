package edges

import (
	"itablev2/engine/internal/model"
	"itablev2/engine/internal/netset"
)

// rel là quan hệ giữa rule chặn và rule ACCEPT về điều kiện phụ.
type rel int

const (
	relCover  rel = iota // điều kiện phụ của rule chặn bao trùm rule ACCEPT
	relUnsure            // không xác định được
	relIgnore            // rõ ràng không giao
)

// relate gộp quan hệ theo từng điều kiện phụ: ignore thắng unsure, unsure thắng cover.
func relate(ac, bc cond, a, b *model.Rule) rel {
	out := relCover
	for _, r := range []rel{relProto(ac, bc), relDst(ac, bc), relIf(ac, bc), relState(a, b), relOpaque(&b.Match)} {
		if r == relIgnore {
			return relIgnore
		}
		if r == relUnsure {
			out = relUnsure
		}
	}
	return out
}

// relProto so proto hiệu lực: khác nhau thì bỏ qua; rule chặn có proto mà ACCEPT không có thì không chắc.
func relProto(ac, bc cond) rel {
	switch {
	case bc.proto == "":
		return relCover
	case ac.proto == "":
		return relUnsure
	case ac.proto != bc.proto:
		return relIgnore
	}
	return relCover
}

// relDst so đích (-d): rule chặn giới hạn đích mà ACCEPT không giới hạn thì không chắc.
func relDst(ac, bc cond) rel {
	if bc.dst == nil {
		return relCover
	}
	if ac.dst == nil {
		return relUnsure
	}
	sa, err1 := netset.FromStrings(ac.dst)
	sb, err2 := netset.FromStrings(bc.dst)
	switch {
	case err1 != nil || err2 != nil:
		return relUnsure
	case sa.Intersect(sb).Empty():
		return relIgnore
	case sb.Covers(sa):
		return relCover
	}
	return relUnsure
}

// relIf so interface vào: khác tên cụ thể (không wildcard) thì bỏ qua.
func relIf(ac, bc cond) rel {
	if bc.inIf == nil {
		return relCover
	}
	if ac.inIf == nil {
		return relUnsure
	}
	if *ac.inIf == *bc.inIf {
		return relCover
	}
	if hasWildcard(*ac.inIf) || hasWildcard(*bc.inIf) {
		return relUnsure
	}
	return relIgnore
}

// hasWildcard cho biết tên interface kết thúc bằng '+'.
func hasWildcard(s string) bool { return len(s) > 0 && s[len(s)-1] == '+' }

// relState so state: rule chặn không chứa NEW thì không chặn được gói mới.
func relState(a, b *model.Rule) rel {
	bs := b.Match.State
	if bs == nil {
		return relCover
	}
	if b.Match.StateNeg {
		return relUnsure
	}
	if !hasState(bs, "NEW") {
		return relIgnore
	}
	if sameStates(a.Match.State, bs) {
		return relCover
	}
	return relUnsure
}

// hasState cho biết danh sách có chứa trạng thái s.
func hasState(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// sameStates so hai tập state (không phân biệt thứ tự).
func sameStates(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for _, x := range a {
		if !hasState(b, x) {
			return false
		}
	}
	return true
}

// relOpaque trả unsure khi rule chặn có điều kiện chưa mô hình hoá (hẹp hơn phần đã mô hình).
func relOpaque(m *model.Match) rel {
	if len(m.UnmodeledMatches) > 0 || m.Sport != nil || m.TCPFlags != nil || m.IcmpType != nil ||
		m.MacSource != nil || m.PktType != nil || m.Limit != nil || m.PhysdevIn != nil ||
		m.PhysdevOut != nil || m.SrcType != nil || m.DstType != nil || m.OutIf != nil {
		return relUnsure
	}
	return relCover
}

// acceptsNew cho biết rule ACCEPT có thể nhận kết nối mới (không chỉ ESTABLISHED/RELATED).
func acceptsNew(r *model.Rule) bool {
	st := r.Match.State
	if st == nil || r.Match.StateNeg {
		return true
	}
	return hasState(st, "NEW")
}
