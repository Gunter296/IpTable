package edges

import (
	"sort"

	"itablev2/engine/internal/canon"
	"itablev2/engine/internal/model"
	"itablev2/engine/internal/netset"
	"itablev2/engine/internal/walk"
)

// computer giữ ngữ cảnh tính cạnh cho một family.
type computer struct {
	in     model.EngineInput
	family string
	w      *walk.Walker
}

// Compute tính mọi cạnh input và publish; w là Walker theo family. Kết quả sắp theo edge_key.
func Compute(in model.EngineInput, w map[string]*walk.Walker) ([]model.Edge, error) {
	fams := make([]string, 0, len(w))
	for f := range w {
		fams = append(fams, f)
	}
	sort.Strings(fams)
	seen := map[string]bool{}
	out := []model.Edge{}
	for _, f := range fams {
		c := &computer{in: in, family: f, w: w[f]}
		es := append(c.inputEdges(), c.publishEdges()...)
		for _, e := range es {
			if !seen[e.EdgeKey] {
				seen[e.EdgeKey] = true
				out = append(out, e)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].EdgeKey < out[j].EdgeKey })
	return out, nil
}

// visitInfo là Visit kèm điều kiện hiệu lực đã tính.
type visitInfo struct {
	v walk.Visit
	c cond
}

// inputEdges tính cạnh cho mọi rule ACCEPT tới được từ hook input.
func (c *computer) inputEdges() []model.Edge {
	visits, _ := c.w.Visits("input")
	infos := make([]visitInfo, len(visits))
	var blockers []visitInfo
	for i, v := range visits {
		infos[i] = visitInfo{v: v, c: effective(v, c.family)}
		if k := v.Rule.Verdict.Kind; k == "drop" || k == "reject" {
			blockers = append(blockers, infos[i])
		}
	}
	var out []model.Edge
	for _, a := range infos {
		if a.v.Rule.Verdict.Kind != "accept" || a.v.Rule.Occurrence != 1 || !acceptsNew(a.v.Rule) || a.c.empty {
			continue
		}
		if e, ok := c.buildInputEdge(a, blockers); ok {
			out = append(out, e)
		}
	}
	return out
}

// accState là phần còn lại của src × dport trong quá trình trừ rule chặn.
type accState struct {
	src       netset.PrefixSet
	ports     netset.PortSet
	uncertain bool
	blocked   []model.BlockedBy
}

// buildInputEdge trừ các rule chặn đứng trước rồi dựng cạnh; ok=false nếu bị chặn hết.
func (c *computer) buildInputEdge(a visitInfo, blockers []visitInfo) (model.Edge, bool) {
	st := &accState{src: a.c.src, ports: a.c.ports, uncertain: a.c.uncertain}
	for _, b := range blockers {
		if b.v.Order >= a.v.Order {
			break
		}
		c.subtract(st, a, b)
	}
	if st.src.Empty() || st.ports.Empty() {
		return model.Edge{}, false
	}
	return c.makeEdge("input", a, st), true
}

// subtract áp một rule chặn lên phần còn lại của rule ACCEPT.
func (c *computer) subtract(st *accState, a, b visitInfo) {
	if b.c.empty {
		return
	}
	switch relate(a.c, b.c, a.v.Rule, b.v.Rule) {
	case relIgnore:
		return
	case relUnsure:
		if !st.src.Intersect(b.c.src).Empty() && !st.ports.Intersect(b.c.ports).Empty() {
			st.uncertain = true
		}
		return
	}
	if b.c.uncertain {
		st.uncertain = true
		return
	}
	si, pi := st.src.Intersect(b.c.src), st.ports.Intersect(b.c.ports)
	if si.Empty() || pi.Empty() {
		return
	}
	ref := model.RuleRefOf(b.v.Chain, b.v.Rule)
	switch {
	case b.c.ports.Covers(st.ports):
		st.src = st.src.Subtract(b.c.src)
	case b.c.src.Covers(st.src):
		st.ports = st.ports.Subtract(b.c.ports)
	default:
		st.uncertain = true
		return
	}
	for _, s := range si.Strings() {
		st.blocked = append(st.blocked, model.BlockedBy{SrcCIDR: s, Rule: ref})
	}
}

// makeEdge dựng model.Edge từ Visit ACCEPT và phần còn lại.
func (c *computer) makeEdge(kind string, a visitInfo, st *accState) model.Edge {
	r, ch := a.v.Rule, a.v.Chain
	eff := "effective"
	if st.uncertain {
		eff = "uncertain"
	} else if len(st.blocked) > 0 {
		eff = "partial"
	}
	e := model.Edge{
		EdgeKey: canon.EdgeKey(c.in.Server.IP, kind, c.family, ch.Table, ch.Name, r.Fingerprint, r.Occurrence),
		Kind:    kind, Family: c.family, SrcNeg: anySrcNeg(a.v),
		InIf: a.c.inIf, Dst: a.c.dst, Effectiveness: eff, Confidence: "full", BlockedBy: nonNilBlocked(st.blocked),
		Rule: model.RuleRefOf(ch, r), Path: nonNilPath(a.v.Path), OriginTag: r.OriginTag,
	}
	if a.c.proto != "" {
		p := a.c.proto
		e.Proto = &p
	}
	if a.c.srcAny {
		e.Src = nilIfAll(st.src, c.family)
	} else {
		e.Src = st.src.Strings()
	}
	if !st.ports.IsAll() {
		e.Dport = st.ports.Ranges()
	}
	return e
}

// anySrcNeg cho biết rule hoặc lệnh jump trên đường đi dùng nguồn phủ định.
func anySrcNeg(v walk.Visit) bool {
	if v.Rule.Match.SrcNeg {
		return true
	}
	for _, j := range v.Jumps {
		if j.Match.SrcNeg {
			return true
		}
	}
	return false
}

// nonNilBlocked đảm bảo blocked_by là mảng rỗng chứ không phải null.
func nonNilBlocked(b []model.BlockedBy) []model.BlockedBy {
	if b == nil {
		return []model.BlockedBy{}
	}
	return b
}

// nonNilPath đảm bảo path là mảng rỗng chứ không phải null.
func nonNilPath(p []model.PathStep) []model.PathStep {
	if p == nil {
		return []model.PathStep{}
	}
	return p
}
