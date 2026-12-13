package policy

import (
	"net/netip"
	"strings"

	"itablev2/engine/internal/model"
	"itablev2/engine/internal/netset"
	"itablev2/engine/internal/walk"
)

// ruleSpec là rule đã đặc hoá theo gói thăm dò: bản sao chỉ còn điều kiện nguồn, can=false nếu không thể khớp.
type ruleSpec struct {
	cp      model.Rule
	can     bool
	partial bool
}

// specializeForward trả các Visit của filter FORWARD đã đặc hoá theo gói thăm dò của đường publish
// (rule không thể khớp bị bỏ cùng cây con; rule còn lại chỉ giữ điều kiện nguồn), kèm cờ partial.
func specializeForward(ctx *Context, p *PublishPath) ([]walk.Visit, bool) {
	all, _ := ctx.Walkers[p.Fam].Visits("forward")
	cache := map[*model.Rule]*ruleSpec{}
	spec := func(r *model.Rule) *ruleSpec {
		if s, ok := cache[r]; ok {
			return s
		}
		s := specializeRule(ctx, p, r)
		cache[r] = s
		return s
	}
	var out []walk.Visit
	partial := false
	for _, v := range all {
		if v.Chain.Table != "filter" {
			continue
		}
		nv, part, ok := specializeVisit(v, spec)
		if ok {
			out, partial = append(out, nv), partial || part
		}
	}
	return out, partial
}

// specializeVisit thay rule và lệnh jump của Visit bằng bản đặc hoá; ok=false nếu có rule không thể khớp.
func specializeVisit(v walk.Visit, spec func(*model.Rule) *ruleSpec) (walk.Visit, bool, bool) {
	partial := false
	nv := v
	nv.Jumps = make([]*model.Rule, len(v.Jumps))
	for i, j := range v.Jumps {
		s := spec(j)
		if !s.can {
			return v, false, false
		}
		nv.Jumps[i], partial = &s.cp, partial || s.partial
	}
	s := spec(v.Rule)
	if !s.can {
		return v, false, false
	}
	nv.Rule = &s.cp
	return nv, partial || s.partial, true
}

// specializeRule đặc hoá một rule: kiểm các điều kiện đích/proto/port/state/interface theo gói thăm dò rồi xoá chúng khỏi bản sao.
func specializeRule(ctx *Context, p *PublishPath, r *model.Rule) *ruleSpec {
	s := &ruleSpec{cp: *r}
	m := &s.cp.Match
	s.partial = len(m.UnmodeledMatches) > 0 || r.MatchPrecision != "exact" || m.DstSet != nil || m.DstRangeRaw != nil || m.AnyPort != nil || m.Sport != nil
	s.can = dstMatches(m, p.ContainerIP) && protoMatches(m, p.Proto) && portMatches(m, p.ContainerPort) &&
		stateMatches(m) && ifMatches(ctx, m)
	m.Dst, m.DstNeg, m.DstSet, m.DstRangeRaw = nil, false, nil, nil
	m.Proto, m.ProtoNeg, m.Dport, m.PortNeg, m.AnyPort, m.Sport = nil, false, nil, false, nil, nil
	m.State, m.StateNeg, m.InIf, m.InIfNeg, m.OutIf, m.OutIfNeg = nil, false, nil, false, nil, false
	return s
}

// dstMatches: điều kiện đích khớp địa chỉ container (set/range thô: coi là khớp).
func dstMatches(m *model.Match, ip netip.Addr) bool {
	if m.Dst == nil {
		return true
	}
	set, err := netset.FromStrings(m.Dst)
	return err != nil || set.Contains(ip) != m.DstNeg
}

// protoMatches: điều kiện proto khớp proto của gói thăm dò.
func protoMatches(m *model.Match, proto string) bool {
	return m.Proto == nil || (*m.Proto == proto) != m.ProtoNeg
}

// portMatches: điều kiện dport khớp port container.
func portMatches(m *model.Match, port int) bool {
	return m.Dport == nil || netset.NewPortSet(m.Dport).Contains(port) != m.PortNeg
}

// stateMatches: gói thăm dò là kết nối mới (NEW).
func stateMatches(m *model.Match) bool {
	if m.State == nil {
		return true
	}
	has := false
	for _, s := range m.State {
		has = has || strings.EqualFold(s, "NEW")
	}
	return has != m.StateNeg
}

// ifMatches: gói từ ngoài vào nên -i interface ảo không khớp; ra interface ảo của container nên -o interface vật lý không khớp.
func ifMatches(ctx *Context, m *model.Match) bool {
	if m.InIf != nil && !m.InIfNeg && isVirtualIface(ctx, *m.InIf) {
		return false
	}
	return m.OutIf == nil || m.OutIfNeg || isVirtualIface(ctx, *m.OutIf)
}

// isVirtualIface cho biết tên interface (có thể kết thúc bằng '+') là interface ảo theo cấu hình.
func isVirtualIface(ctx *Context, name string) bool {
	return ctx.Cfg.MatchVirtualIface(strings.TrimSuffix(name, "+"))
}
