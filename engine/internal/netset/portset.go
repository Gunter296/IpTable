package netset

import "sort"

// PortSet là tập port; nil khi dựng = 0-65535 (D-012).
type PortSet struct {
	r [][2]int
}

// NewPortSet dựng tập từ các dải [lo, hi]; nil = tất cả, rỗng = không port nào.
func NewPortSet(in [][2]int) PortSet {
	if in == nil {
		return PortSet{r: [][2]int{{0, 65535}}}
	}
	return PortSet{r: mergeRanges(append([][2]int(nil), in...))}
}

// Empty cho biết tập không có port nào.
func (s PortSet) Empty() bool { return len(s.r) == 0 }

// IsAll cho biết tập là 0-65535.
func (s PortSet) IsAll() bool { return len(s.r) == 1 && s.r[0][0] == 0 && s.r[0][1] == 65535 }

// Ranges trả các dải đã gộp và sắp.
func (s PortSet) Ranges() [][2]int { return append([][2]int{}, s.r...) }

// Contains cho biết port có thuộc tập không.
func (s PortSet) Contains(p int) bool {
	for _, r := range s.r {
		if p >= r[0] && p <= r[1] {
			return true
		}
	}
	return false
}

// Intersect trả giao hai tập port.
func (s PortSet) Intersect(o PortSet) PortSet {
	out := [][2]int{}
	for _, a := range s.r {
		for _, b := range o.r {
			lo, hi := max(a[0], b[0]), min(a[1], b[1])
			if lo <= hi {
				out = append(out, [2]int{lo, hi})
			}
		}
	}
	return PortSet{r: mergeRanges(out)}
}

// Subtract trả s trừ o.
func (s PortSet) Subtract(o PortSet) PortSet {
	cur := s.r
	for _, b := range o.r {
		next := [][2]int{}
		for _, a := range cur {
			if b[1] < a[0] || b[0] > a[1] {
				next = append(next, a)
				continue
			}
			if a[0] < b[0] {
				next = append(next, [2]int{a[0], b[0] - 1})
			}
			if a[1] > b[1] {
				next = append(next, [2]int{b[1] + 1, a[1]})
			}
		}
		cur = next
	}
	return PortSet{r: mergeRanges(cur)}
}

// Count trả tổng số port trong tập.
func (s PortSet) Count() int {
	n := 0
	for _, r := range s.r {
		n += r[1] - r[0] + 1
	}
	return n
}

// mergeRanges sắp và gộp các dải chồng hoặc liền nhau.
func mergeRanges(in [][2]int) [][2]int {
	sort.Slice(in, func(i, j int) bool { return in[i][0] < in[j][0] })
	out := [][2]int{}
	for _, r := range in {
		if r[0] > r[1] {
			r[0], r[1] = r[1], r[0]
		}
		if n := len(out); n > 0 && r[0] <= out[n-1][1]+1 {
			out[n-1][1] = max(out[n-1][1], r[1])
			continue
		}
		out = append(out, r)
	}
	return out
}

// Covers cho biết s chứa trọn o.
func (s PortSet) Covers(o PortSet) bool { return o.Subtract(s).Empty() }

// Overlaps cho biết hai tập port có giao nhau (không cấp phát).
func (s PortSet) Overlaps(o PortSet) bool {
	for _, a := range s.r {
		for _, b := range o.r {
			if max(a[0], b[0]) <= min(a[1], b[1]) {
				return true
			}
		}
	}
	return false
}
