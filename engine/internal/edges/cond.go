// Package edges tính cạnh đồ thị (edge/1.0) từ các Visit của walker.
package edges

import (
	"itablev2/engine/internal/model"
	"itablev2/engine/internal/netset"
	"itablev2/engine/internal/walk"
)

// cond là điều kiện hiệu lực của một Visit: điều kiện rule giao với các lệnh jump trên đường đi.
type cond struct {
	src       netset.PrefixSet
	ports     netset.PortSet
	proto     string // rỗng = mọi proto
	srcAny    bool   // không rule nào trên đường đi giới hạn nguồn
	dst       []string
	inIf      *string
	uncertain bool
	empty     bool
}

// effective tính điều kiện hiệu lực của Visit trong family cho trước.
func effective(v walk.Visit, family string) cond {
	c := cond{src: netset.All(family), ports: netset.NewPortSet(nil), srcAny: true}
	for _, r := range v.Jumps {
		c.fold(r)
	}
	c.fold(v.Rule)
	return c
}

// fold giao điều kiện của một rule vào cond.
func (c *cond) fold(r *model.Rule) {
	m := &r.Match
	if r.MatchPrecision != "exact" {
		c.uncertain = true
	}
	c.foldSrc(m)
	c.foldProto(m)
	c.foldDstIf(m)
	switch {
	case m.AnyPort != nil:
		c.uncertain = true
		c.ports = c.ports.Intersect(netset.NewPortSet(m.AnyPort))
	case m.Dport != nil:
		if m.PortNeg {
			c.uncertain = true
		} else {
			c.ports = c.ports.Intersect(netset.NewPortSet(m.Dport))
		}
	}
	if c.ports.Empty() || c.src.Empty() {
		c.empty = true
	}
}

// foldSrc giao nguồn; phủ định, ipset và range thô làm cạnh không chắc.
func (c *cond) foldSrc(m *model.Match) {
	if m.SrcNeg || m.SrcSet != nil || m.SrcRangeRaw != nil {
		c.uncertain = true
		if m.SrcNeg || m.Src == nil {
			return
		}
	}
	s, err := netset.FromStrings(m.Src)
	if err != nil {
		c.uncertain = true
		return
	}
	c.srcAny = false
	c.src = c.src.Intersect(s)
}

// foldDstIf ghi nhận đích và interface vào (giá trị của rule sâu hơn ghi đè).
func (c *cond) foldDstIf(m *model.Match) {
	if m.DstNeg || m.DstSet != nil || m.DstRangeRaw != nil || m.InIfNeg {
		c.uncertain = true
	}
	if m.Dst != nil && !m.DstNeg {
		c.dst = m.Dst
	}
	if m.InIf != nil && !m.InIfNeg {
		c.inIf = m.InIf
	}
}

// foldProto gộp proto; hai proto khác nhau trên cùng đường đi thì cond rỗng.
func (c *cond) foldProto(m *model.Match) {
	if m.Proto == nil {
		return
	}
	if m.ProtoNeg {
		c.uncertain = true
		return
	}
	if c.proto != "" && c.proto != *m.Proto {
		c.empty = true
		return
	}
	c.proto = *m.Proto
}
