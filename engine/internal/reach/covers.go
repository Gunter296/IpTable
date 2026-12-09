package reach

import (
	"strings"

	"itablev2/engine/internal/model"
	"itablev2/engine/internal/netset"
)

// SideCovers cho biết điều kiện phụ (dst, in_if, out_if, state, sport, ...) của coverer bao trùm covered.
// Không xác định được thì trả false (an toàn: không che).
func SideCovers(coverer, covered *model.Rule) bool {
	c, d := &coverer.Match, &covered.Match
	if len(c.UnmodeledMatches) > 0 || c.AnyPort != nil || d.AnyPort != nil || c.Limit != nil {
		return false
	}
	return dstCovers(c, d) && ifCovers(c.InIf, d.InIf, c.InIfNeg, d.InIfNeg) &&
		ifCovers(c.OutIf, d.OutIf, c.OutIfNeg, d.OutIfNeg) && stateCovers(c, d) &&
		sportCovers(c, d) && opaqueCovers(c, d)
}

// dstCovers so điều kiện đích (-d, set, range thô).
func dstCovers(c, d *model.Match) bool {
	if c.DstSet != nil || c.DstRangeRaw != nil || c.DstNeg {
		return false
	}
	if c.Dst == nil {
		return true
	}
	if d.Dst == nil || d.DstNeg || d.DstSet != nil || d.DstRangeRaw != nil {
		return false
	}
	cs, e1 := netset.FromStrings(c.Dst)
	ds, e2 := netset.FromStrings(d.Dst)
	return e1 == nil && e2 == nil && cs.Covers(ds)
}

// ifCovers so tên interface: bằng nhau hoặc coverer là wildcard '+' bao trùm.
func ifCovers(c, d *string, cneg, dneg bool) bool {
	if c == nil {
		return !cneg
	}
	if d == nil || cneg || dneg {
		return d != nil && cneg && dneg && *c == *d
	}
	if *c == *d {
		return true
	}
	return strings.HasSuffix(*c, "+") && strings.HasPrefix(*d, strings.TrimSuffix(*c, "+"))
}

// stateCovers so tập state: coverer phải là tập cha.
func stateCovers(c, d *model.Match) bool {
	if c.State == nil {
		return !c.StateNeg
	}
	if d.State == nil || c.StateNeg || d.StateNeg {
		return false
	}
	for _, s := range d.State {
		if !has(c.State, s) {
			return false
		}
	}
	return true
}

// sportCovers so port nguồn.
func sportCovers(c, d *model.Match) bool {
	if c.Sport == nil {
		return true
	}
	if d.Sport == nil || c.PortNeg || d.PortNeg {
		return false
	}
	return netset.NewPortSet(c.Sport).Covers(netset.NewPortSet(d.Sport))
}

// opaqueCovers: điều kiện chưa mô hình hoá của coverer chỉ chấp nhận khi covered có giá trị y hệt.
func opaqueCovers(c, d *model.Match) bool {
	return eqOpt(c.IcmpType, d.IcmpType) && eqOpt(c.MacSource, d.MacSource) && eqOpt(c.PktType, d.PktType) &&
		eqOpt(c.PhysdevIn, d.PhysdevIn) && eqOpt(c.PhysdevOut, d.PhysdevOut) &&
		eqOpt(c.SrcType, d.SrcType) && eqOpt(c.DstType, d.DstType) && c.TCPFlags == nil
}

// eqOpt đúng khi c nil, hoặc c và d cùng giá trị.
func eqOpt(c, d *string) bool { return c == nil || (d != nil && *c == *d) }
