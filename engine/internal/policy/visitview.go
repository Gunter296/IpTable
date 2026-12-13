package policy

import (
	"net/netip"

	"itablev2/engine/internal/model"
	"itablev2/engine/internal/netset"
	"itablev2/engine/internal/reach"
)

// VisitView là một Visit ACCEPT tới được của INPUT cùng nguồn hiệu lực và port theo proto (dùng chung cho MANY-PORTS và gộp ngang).
type VisitView struct {
	VR reach.VisitResult
	// Class là nguồn hiệu lực đã phân loại; Ports là port tới được theo proto ("tcp", "udp").
	Class    SourceClass
	Ports    map[string]netset.PortSet
	AllPorts bool
	// Prefixes là các prefix của Class.Src (tính một lần để so khối nhanh).
	Prefixes []netip.Prefix
}

// viewsOf dựng VisitView cho mọi Visit ACCEPT tới được của INPUT thuộc family (nguồn rỗng bị bỏ).
func viewsOf(ctx *Context, fam string) []VisitView {
	var out []VisitView
	for _, vr := range inputAccepts(ctx, fam) {
		cl := ClassifySource(ctx, fam, vr)
		if cl.Empty() {
			continue
		}
		out = append(out, VisitView{VR: vr, Class: cl, Ports: portsByProto(vr), AllPorts: effectiveAllPorts(vr), Prefixes: cl.Src.Prefixes()})
	}
	return out
}

// portsByProto trả hợp port của các hộp còn tới được theo proto tcp/udp (hộp không giới hạn proto tính cho cả hai).
func portsByProto(vr reach.VisitResult) map[string]netset.PortSet {
	out := map[string]netset.PortSet{}
	for _, b := range vr.Reach {
		for _, pr := range []string{"tcp", "udp"} {
			if b.Proto.Intersect(reach.Protos(pr)).Empty() {
				continue
			}
			out[pr] = unionPorts(out[pr], b.Ports)
		}
	}
	return out
}

// unionPorts trả hợp hai tập port (tập zero value là rỗng).
func unionPorts(a, b netset.PortSet) netset.PortSet {
	return netset.NewPortSet(append(a.Ranges(), b.Ranges()...))
}

// ruleRefOf trả RuleRef của rule trong Visit.
func (v VisitView) ruleRef() model.RuleRef { return model.RuleRefOf(v.VR.Visit.Chain, v.VR.Visit.Rule) }

// effectiveAllPorts cho biết rule (theo điều kiện hiệu lực, không trừ phần rule trước đã xử lý) không giới hạn port của tcp/udp.
func effectiveAllPorts(vr reach.VisitResult) bool {
	full := netset.NewPortSet([][2]int{{1, 65535}})
	for _, b := range vr.Effective {
		for _, pr := range []string{"tcp", "udp"} {
			if !b.Proto.Intersect(reach.Protos(pr)).Empty() && b.Ports.Covers(full) {
				return true
			}
		}
	}
	return false
}
