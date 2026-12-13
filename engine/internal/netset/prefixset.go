// Package netset cung cấp tập CIDR và tập port với phép giao, trừ, chứa.
package netset

import (
	"fmt"
	"net/netip"
	"sort"
)

// PrefixSet là tập rời các prefix; Any = mọi địa chỉ (null theo D-012), tập rỗng = không khớp gì.
type PrefixSet struct {
	any bool
	p   []netip.Prefix
}

// AnySet trả tập "tất cả" không gắn family.
func AnySet() PrefixSet { return PrefixSet{any: true} }

// All trả tập mọi địa chỉ của một family ("ip" hoặc "ip6").
func All(family string) PrefixSet {
	if family == "ip6" {
		return PrefixSet{p: []netip.Prefix{netip.MustParsePrefix("::/0")}}
	}
	return PrefixSet{p: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}}
}

// FromStrings dựng tập từ danh sách CIDR; nil = tất cả, [] = rỗng.
func FromStrings(in []string) (PrefixSet, error) {
	if in == nil {
		return AnySet(), nil
	}
	ps := make([]netip.Prefix, 0, len(in))
	for _, s := range in {
		p, err := parsePrefix(s)
		if err != nil {
			return PrefixSet{}, err
		}
		ps = append(ps, p)
	}
	return PrefixSet{p: normalize(ps)}, nil
}

// FromPrefixes dựng tập từ danh sách prefix.
func FromPrefixes(ps []netip.Prefix) PrefixSet {
	cp := make([]netip.Prefix, len(ps))
	for i, p := range ps {
		cp[i] = p.Masked()
	}
	return PrefixSet{p: normalize(cp)}
}

// FromPrefixesOne dựng tập từ đúng một prefix.
func FromPrefixesOne(p netip.Prefix) PrefixSet { return FromPrefixes([]netip.Prefix{p}) }

// parsePrefix đọc CIDR hoặc IP trần (coi là /32 hoặc /128).
func parsePrefix(s string) (netip.Prefix, error) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("CIDR sai %q", s)
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// IsAny cho biết tập là "tất cả" chưa gắn family.
func (s PrefixSet) IsAny() bool { return s.any }

// Empty cho biết tập không chứa địa chỉ nào.
func (s PrefixSet) Empty() bool { return !s.any && len(s.p) == 0 }

// Prefixes trả các prefix (rỗng nếu tập là Any).
func (s PrefixSet) Prefixes() []netip.Prefix { return append([]netip.Prefix(nil), s.p...) }

// Strings trả danh sách CIDR; Any trả nil (null).
func (s PrefixSet) Strings() []string {
	if s.any {
		return nil
	}
	out := make([]string, len(s.p))
	for i, p := range s.p {
		out[i] = p.String()
	}
	return out
}

// Contains cho biết địa chỉ có thuộc tập không.
func (s PrefixSet) Contains(a netip.Addr) bool {
	if s.any {
		return true
	}
	for _, p := range s.p {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// expand đổi Any thành hai prefix toàn cục ip và ip6.
func (s PrefixSet) expand() PrefixSet {
	if !s.any {
		return s
	}
	return PrefixSet{p: []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}}
}

// Intersect trả giao của hai tập.
func (s PrefixSet) Intersect(o PrefixSet) PrefixSet {
	if s.any {
		return o
	}
	if o.any {
		return s
	}
	var out []netip.Prefix
	for _, a := range s.p {
		for _, b := range o.p {
			if a.Bits() <= b.Bits() && a.Contains(b.Addr()) {
				out = append(out, b)
			} else if b.Bits() <= a.Bits() && b.Contains(a.Addr()) {
				out = append(out, a)
			}
		}
	}
	return PrefixSet{p: normalize(out)}
}

// Subtract trả s trừ o.
func (s PrefixSet) Subtract(o PrefixSet) PrefixSet {
	if o.Empty() {
		return s
	}
	cur := s.expand().p
	for _, b := range o.expand().p {
		var next []netip.Prefix
		for _, a := range cur {
			next = append(next, subtractPrefix(a, b)...)
		}
		cur = next
	}
	return PrefixSet{p: normalize(cur)}
}

// Union trả hợp của hai tập.
func (s PrefixSet) Union(o PrefixSet) PrefixSet {
	if s.any || o.any {
		return AnySet()
	}
	return PrefixSet{p: normalize(append(append([]netip.Prefix(nil), s.p...), o.p...))}
}

// Covers cho biết s chứa trọn o.
func (s PrefixSet) Covers(o PrefixSet) bool {
	return o.Subtract(s).Empty()
}

// subtractPrefix trả các prefix của a sau khi bỏ b (chia đôi đệ quy).
func subtractPrefix(a, b netip.Prefix) []netip.Prefix {
	if !a.Overlaps(b) {
		return []netip.Prefix{a}
	}
	if b.Bits() <= a.Bits() {
		return nil
	}
	lo, hi := halves(a)
	return append(subtractPrefix(lo, b), subtractPrefix(hi, b)...)
}

// halves chia prefix thành hai nửa.
func halves(a netip.Prefix) (netip.Prefix, netip.Prefix) {
	bits := a.Bits() + 1
	lo := netip.PrefixFrom(a.Addr(), bits).Masked()
	hiAddr := setBit(a.Addr(), a.Bits())
	return lo, netip.PrefixFrom(hiAddr, bits).Masked()
}

// setBit đặt bit thứ i (từ trái) của địa chỉ về 1.
func setBit(a netip.Addr, i int) netip.Addr {
	b := a.AsSlice()
	b[i/8] |= 0x80 >> (i % 8)
	out, _ := netip.AddrFromSlice(b)
	return out
}

// normalize sắp, loại prefix bị chứa và gộp hai prefix anh em.
func normalize(ps []netip.Prefix) []netip.Prefix {
	sort.Slice(ps, func(i, j int) bool { return less(ps[i], ps[j]) })
	cur := dropContained(ps)
	for {
		merged, changed := mergeSiblings(cur)
		if !changed {
			return merged
		}
		cur = dropContained(merged)
	}
}

// less so sánh prefix theo địa chỉ rồi theo độ dài.
func less(a, b netip.Prefix) bool {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c < 0
	}
	return a.Bits() < b.Bits()
}

// dropContained bỏ prefix nằm trọn trong prefix đứng trước (đầu vào đã sắp).
func dropContained(ps []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range ps {
		if n := len(out); n > 0 && out[n-1].Bits() <= p.Bits() && out[n-1].Contains(p.Addr()) {
			continue
		}
		out = append(out, p)
	}
	return out
}

// mergeSiblings gộp các cặp prefix anh em liền nhau thành prefix cha.
func mergeSiblings(ps []netip.Prefix) ([]netip.Prefix, bool) {
	var out []netip.Prefix
	changed := false
	for i := 0; i < len(ps); i++ {
		if i+1 < len(ps) && ps[i].Bits() == ps[i+1].Bits() && ps[i].Bits() > 0 {
			parent := netip.PrefixFrom(ps[i].Addr(), ps[i].Bits()-1).Masked()
			lo, hi := halves(parent)
			if lo == ps[i] && hi == ps[i+1] {
				out = append(out, parent)
				i++
				changed = true
				continue
			}
		}
		out = append(out, ps[i])
	}
	return out, changed
}

// Overlaps cho biết hai tập có giao nhau (không cấp phát).
func (s PrefixSet) Overlaps(o PrefixSet) bool {
	if s.any || o.any {
		return !s.Empty() && !o.Empty()
	}
	for _, a := range s.p {
		for _, b := range o.p {
			if a.Overlaps(b) {
				return true
			}
		}
	}
	return false
}
