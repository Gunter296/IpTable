// Package reach tính phần gói tin còn tới được từng rule (che cộng dồn theo thứ tự duyệt, D-037).
package reach

import (
	"sort"

	"itablev2/engine/internal/model"
	"itablev2/engine/internal/netset"
)

// ProtoSet là tập proto: danh sách (incl) hoặc tất cả trừ danh sách.
type ProtoSet struct {
	incl  bool
	names []string
}

// AllProtos trả tập mọi proto.
func AllProtos() ProtoSet { return ProtoSet{} }

// Protos trả tập đúng các proto đã cho.
func Protos(names ...string) ProtoSet {
	return ProtoSet{incl: true, names: dedupSorted(names)}
}

// dedupSorted trả bản sao đã sắp, bỏ trùng.
func dedupSorted(in []string) []string {
	s := append([]string(nil), in...)
	sort.Strings(s)
	out := s[:0]
	for i, x := range s {
		if i == 0 || x != s[i-1] {
			out = append(out, x)
		}
	}
	return out
}

// has cho biết danh sách chứa tên.
func has(l []string, n string) bool {
	for _, x := range l {
		if x == n {
			return true
		}
	}
	return false
}

// Empty cho biết tập không có proto nào.
func (p ProtoSet) Empty() bool { return p.incl && len(p.names) == 0 }

// Intersect trả giao của hai tập proto.
func (p ProtoSet) Intersect(o ProtoSet) ProtoSet {
	switch {
	case p.incl && o.incl:
		return Protos(filter(p.names, func(n string) bool { return has(o.names, n) })...)
	case p.incl:
		return Protos(filter(p.names, func(n string) bool { return !has(o.names, n) })...)
	case o.incl:
		return o.Intersect(p)
	}
	return ProtoSet{names: dedupSorted(append(append([]string(nil), p.names...), o.names...))}
}

// Subtract trả p trừ o.
func (p ProtoSet) Subtract(o ProtoSet) ProtoSet {
	switch {
	case p.incl && o.incl:
		return Protos(filter(p.names, func(n string) bool { return !has(o.names, n) })...)
	case p.incl:
		return Protos(filter(p.names, func(n string) bool { return has(o.names, n) })...)
	case o.incl:
		return ProtoSet{names: dedupSorted(append(append([]string(nil), p.names...), o.names...))}
	}
	return Protos(filter(o.names, func(n string) bool { return !has(p.names, n) })...)
}

// filter giữ phần tử thoả điều kiện.
func filter(in []string, keep func(string) bool) []string {
	var out []string
	for _, x := range in {
		if keep(x) {
			out = append(out, x)
		}
	}
	return out
}

// Box là một hộp 3 chiều (src × proto × dport).
type Box struct {
	Src   netset.PrefixSet
	Proto ProtoSet
	Ports netset.PortSet
}

// Empty cho biết hộp không chứa gói nào.
func (b Box) Empty() bool { return b.Src.Empty() || b.Proto.Empty() || b.Ports.Empty() }

// Intersect trả giao hai hộp.
func (b Box) Intersect(o Box) Box {
	return Box{Src: b.Src.Intersect(o.Src), Proto: b.Proto.Intersect(o.Proto), Ports: b.Ports.Intersect(o.Ports)}
}

// Disjoint kiểm nhanh hai hộp không giao (chiều rẻ trước, không cấp phát với port/src).
func (b Box) Disjoint(o Box) bool {
	return !b.Ports.Overlaps(o.Ports) || !b.Src.Overlaps(o.Src) || b.Proto.Intersect(o.Proto).Empty()
}

// subtract trả b − r thành các hộp rời nhau (công thức spec 5.1).
func (b Box) subtract(r Box) []Box {
	parts := []Box{
		{Src: b.Src.Subtract(r.Src), Proto: b.Proto, Ports: b.Ports},
		{Src: b.Src.Intersect(r.Src), Proto: b.Proto.Subtract(r.Proto), Ports: b.Ports},
		{Src: b.Src.Intersect(r.Src), Proto: b.Proto.Intersect(r.Proto), Ports: b.Ports.Subtract(r.Ports)},
	}
	out := parts[:0]
	for _, p := range parts {
		if !p.Empty() {
			out = append(out, p)
		}
	}
	return out
}

// Space là hợp các hộp rời nhau.
type Space []Box

// Empty cho biết không gian rỗng.
func (s Space) Empty() bool {
	for _, b := range s {
		if !b.Empty() {
			return false
		}
	}
	return true
}

// Subtract trả s − o.
func (s Space) Subtract(o Space) Space {
	cur := s
	for _, r := range o {
		var next Space
		for _, b := range cur {
			next = append(next, b.subtract(r)...)
		}
		cur = next
	}
	return cur
}

// Intersect trả giao của hai không gian.
func (s Space) Intersect(o Space) Space {
	var out Space
	for _, a := range s {
		for _, b := range o {
			if x := a.Intersect(b); !x.Empty() {
				out = append(out, x)
			}
		}
	}
	return out
}

// Union trả hợp (nối danh sách; không bảo đảm rời nhau).
func (s Space) Union(o Space) Space { return append(append(Space(nil), s...), o...) }

// FromRule trả phần điều kiện (src, proto, dport) của rule; src_neg → phần bù trong family.
func FromRule(r *model.Rule, family string) Space {
	b := Box{Src: netset.All(family), Proto: AllProtos(), Ports: netset.NewPortSet(nil)}
	m := &r.Match
	if m.Src != nil {
		if s, err := netset.FromStrings(m.Src); err == nil {
			b.Src = srcOf(s, m.SrcNeg, family)
		}
	}
	if m.Proto != nil {
		b.Proto = Protos(*m.Proto)
		if m.ProtoNeg {
			b.Proto = AllProtos().Subtract(b.Proto)
		}
	}
	if m.Dport != nil {
		b.Ports = netset.NewPortSet(m.Dport)
		if m.PortNeg {
			b.Ports = netset.NewPortSet(nil).Subtract(b.Ports)
		}
	}
	if b.Empty() {
		return nil
	}
	return Space{b}
}

// srcOf giao nguồn với family, hoặc lấy phần bù khi phủ định.
func srcOf(s netset.PrefixSet, neg bool, family string) netset.PrefixSet {
	all := netset.All(family)
	if neg {
		return all.Subtract(s)
	}
	return all.Intersect(s)
}
