package policy

import (
	"net/netip"

	"itablev2/engine/internal/netset"
	"itablev2/engine/internal/reach"
	"itablev2/engine/internal/walk"
)

// SourceClass là kết quả phân loại tập nguồn hiệu lực của một Visit (spec exposure mục 5.1).
type SourceClass struct {
	// All: nguồn là mọi địa chỉ của family (null hoặc 0.0.0.0/0, ::/0 sau khi trừ phần đã bị xử lý phía trên).
	All bool
	// Priv, Pub, Fake: phần không-public, public chưa có route, public đã có route nội bộ.
	Priv, Pub, Fake netset.PrefixSet
	// Tun: phần thuộc tunnel (dải tunnel, hoặc toàn bộ nguồn nếu -i khớp interface tunnel).
	Tun netset.PrefixSet
	// Src là toàn bộ nguồn hiệu lực S.
	Src netset.PrefixSet
	// Partial: có phần chưa mô phỏng chính xác (set/range không bung được, over_approx, policy routing, thiếu ROUTES).
	Partial bool
	Notes   []string
}

// Empty cho biết không có nguồn nào tới được.
func (c SourceClass) Empty() bool { return !c.All && c.Src.Empty() }

// ClassifySource tính và phân loại tập nguồn hiệu lực của Visit tới được: chiếu vr.Reach xuống chiều src,
// giao với dải `-m iprange` trên đường đi, rồi tách Priv/Pub/Fake/Tun.
func ClassifySource(ctx *Context, fam string, vr reach.VisitResult) SourceClass {
	s, partial, notes := effectiveSources(fam, vr)
	return ClassifySet(ctx, fam, s, partial, notes, vr.Visit)
}

// ClassifySet phân loại một tập nguồn đã tính sẵn (v là Visit để xét interface tunnel).
func ClassifySet(ctx *Context, fam string, s netset.PrefixSet, partial bool, notes []string, v walk.Visit) SourceClass {
	if s.Empty() {
		return SourceClass{}
	}
	cl := SourceClass{Src: s, Partial: partial, Notes: notes}
	if s.Covers(netset.All(fam)) {
		cl.All = true
	} else {
		cl.splitPublic(ctx, fam)
	}
	cl.Tun = tunnelPart(ctx, v, s)
	return cl
}

// effectiveSources trả hợp src của các hộp reach, đã giao với iprange; partial/notes khi có phần không mô hình hoá chính xác.
func effectiveSources(fam string, vr reach.VisitResult) (netset.PrefixSet, bool, []string) {
	var ps []netset.PrefixSet
	for _, b := range vr.Reach {
		ps = append(ps, b.Src)
	}
	s := netset.FromPrefixes(nil)
	for _, p := range ps {
		s = s.Union(p)
	}
	partial, notes := false, []string(nil)
	for _, r := range pathRules(vr.Visit) {
		if r.MatchPrecision != "exact" || r.Match.SrcSet != nil {
			partial = true
		}
		if r.Match.SrcRangeRaw == nil {
			continue
		}
		rs, ok := parseSrcRange(*r.Match.SrcRangeRaw, fam)
		if !ok {
			partial, notes = true, append(notes, "dải src không bung được: "+*r.Match.SrcRangeRaw)
			continue
		}
		s = s.Intersect(rs)
	}
	return s, partial, notes
}

// splitPublic tách Pub, Priv, Fake từ Src và gắn partial khi thiếu ROUTES hoặc có policy routing chưa xét.
func (c *SourceClass) splitPublic(ctx *Context, fam string) {
	pub := netset.PublicPart(c.Src)
	c.Priv = c.Src.Subtract(pub)
	internal, unmodeled := routeSets(ctx, fam)
	c.Fake = pub.Intersect(internal)
	c.Pub = pub.Subtract(internal)
	if !statusOK(ctx.In.SectionStatus[SecRoutes]) {
		c.Partial = true
		c.Notes = append(c.Notes, "thiếu ROUTES: chưa tách route nội bộ")
	}
	if !c.Pub.Intersect(unmodeled).Empty() {
		c.Partial = true
		c.Notes = append(c.Notes, "có policy routing chưa xét")
	}
}

// tunnelIface trả tên interface tunnel (-i) trên đường đi của Visit, rỗng nếu không có.
func tunnelIface(ctx *Context, v walk.Visit) string {
	for _, r := range pathRules(v) {
		if r.Match.InIf != nil && !r.Match.InIfNeg && ctx.Cfg.MatchTunnelIface(*r.Match.InIf) {
			return *r.Match.InIf
		}
	}
	return ""
}

// tunnelPart trả phần nguồn thuộc tunnel: toàn bộ s nếu -i khớp interface tunnel, ngược lại s giao dải tunnel.ranges.
func tunnelPart(ctx *Context, v walk.Visit, s netset.PrefixSet) netset.PrefixSet {
	if tunnelIface(ctx, v) != "" {
		return s
	}
	if len(ctx.Cfg.Tunnel.Ranges) == 0 {
		return netset.FromPrefixes(nil)
	}
	rs, err := netset.FromStrings(ctx.Cfg.Tunnel.Ranges)
	if err != nil {
		return netset.FromPrefixes(nil)
	}
	return s.Intersect(rs)
}

// parseSrcRange đổi "a-b" (iprange) thành tập prefix; ok=false nếu sai cú pháp, đảo ngược hoặc khác family.
func parseSrcRange(raw, fam string) (netset.PrefixSet, bool) {
	lo, hi, ok := splitRange(raw)
	if !ok || lo.Is6() != (fam == "ip6") || lo.Compare(hi) > 0 {
		return netset.PrefixSet{}, false
	}
	var ps []netip.Prefix
	for cur := lo; ; {
		p := largestPrefix(cur, hi)
		ps = append(ps, p)
		end := lastAddr(p)
		if end.Compare(hi) >= 0 {
			break
		}
		cur = end.Next()
	}
	return netset.FromPrefixes(ps), true
}

// splitRange tách chuỗi "a-b" thành hai địa chỉ.
func splitRange(raw string) (lo, hi netip.Addr, ok bool) {
	for i := 0; i < len(raw); i++ {
		if raw[i] != '-' {
			continue
		}
		a, e1 := netip.ParseAddr(raw[:i])
		b, e2 := netip.ParseAddr(raw[i+1:])
		return a, b, e1 == nil && e2 == nil && a.Is6() == b.Is6()
	}
	return lo, hi, false
}

// largestPrefix trả prefix lớn nhất bắt đầu tại a mà không vượt quá hi.
func largestPrefix(a, hi netip.Addr) netip.Prefix {
	for bits := 0; bits <= a.BitLen(); bits++ {
		p := netip.PrefixFrom(a, bits)
		if p.Masked().Addr() == a && lastAddr(p).Compare(hi) <= 0 {
			return p
		}
	}
	return netip.PrefixFrom(a, a.BitLen())
}

// lastAddr trả địa chỉ cuối của prefix.
func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// blockWidth trả độ rộng khối gộp CIDR: số bit prefix nhỏ nhất (khối lớn nhất) của tập; tập rỗng trả 128.
func blockWidth(s netset.PrefixSet) int {
	w := 128
	for _, p := range s.Prefixes() {
		if p.Bits() < w {
			w = p.Bits()
		}
	}
	return w
}

// addrCount trả số địa chỉ IPv4 của tập (bão hoà ở 1<<32); IPv6 trả 0 vì chỉ dùng ngưỡng prefix.
func addrCount(s netset.PrefixSet) uint64 {
	var n uint64
	for _, p := range s.Prefixes() {
		if p.Addr().Is4() {
			n += 1 << (32 - p.Bits())
		}
	}
	return n
}

// ruleHasRange cho biết rule trên đường đi có iprange (dùng khi chấm BROAD theo số IP).
func ruleHasRange(v walk.Visit) bool {
	for _, r := range pathRules(v) {
		if r.Match.SrcRangeRaw != nil {
			return true
		}
	}
	return false
}
