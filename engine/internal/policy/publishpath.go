package policy

import (
	"net/netip"
	"strings"

	"itablev2/engine/internal/edges"
	"itablev2/engine/internal/model"
	"itablev2/engine/internal/netset"
	"itablev2/engine/internal/reach"
	"itablev2/engine/internal/walk"
)

// PublishPath là đường publish của một rule DNAT: tập nguồn còn tới được container sau PREROUTING và FORWARD.
type PublishPath struct {
	Fam string
	// Kind: "docker" (DNAT thường), "k8s" (đi qua KUBE-NODEPORTS/KUBE-FW-/KUBE-EXT-) hoặc "internal" (KUBE-SERVICES tới ClusterIP, không phơi ra ngoài).
	Kind string
	// Visit là Visit của rule DNAT ở prerouting; Reach là kết quả reach của nó (cho port host).
	Visit walk.Visit
	Reach reach.VisitResult
	// ContainerIP, ContainerPort, Proto là đích sau DNAT; BindIP là địa chỉ đích host của rule (rỗng nếu mọi địa chỉ).
	ContainerIP   netip.Addr
	ContainerPort int
	Proto, BindIP string
	// Src là tập nguồn còn lại đã phân loại.
	Src SourceClass
	// Narrowed: tập nguồn khác All. CNIUnknown: không xác định được đường FORWARD (giữ tập sau PREROUTING). Calico: máy có chain cali-*.
	Narrowed, CNIUnknown, Calico bool
	Notes                        []string
}

// cniPrefixes là tiền tố tên interface của CNI (đích DNAT nằm trên các interface này nghĩa là pod cùng node).
var cniPrefixes = []string{"cni", "cali", "flannel", "lxc", "weave", "cilium"}

// PublishPaths trả đường publish của mọi rule DNAT (occurrence 1) ở prerouting của family (tính một lần).
func PublishPaths(ctx *Context, fam string) []PublishPath {
	if r, ok := ctx.pub[fam]; ok {
		return r
	}
	var out []PublishPath
	if d := ctx.Reach[fam]; d != nil {
		for _, vr := range d.Results {
			if p, ok := newPublishPath(ctx, fam, vr); ok {
				out = append(out, p)
			}
		}
	}
	if ctx.pub == nil {
		ctx.pub = map[string][]PublishPath{}
	}
	ctx.pub[fam] = out
	return out
}

// newPublishPath dựng đường publish nếu Visit là rule DNAT hợp lệ ở prerouting.
func newPublishPath(ctx *Context, fam string, vr reach.VisitResult) (PublishPath, bool) {
	r := vr.Visit.Rule
	if r.Occurrence != 1 || !strings.EqualFold(r.Verdict.TargetName(), "DNAT") || rootHook(ctx, fam, vr.Visit) != "prerouting" {
		return PublishPath{}, false
	}
	ip, port, ok := edges.ParseDnat(r)
	if !ok || loopbackBind(r) || ip.Is6() != (fam == "ip6") {
		return PublishPath{}, false
	}
	p := PublishPath{Fam: fam, Kind: publishKind(vr.Visit), Visit: vr.Visit, Reach: vr, ContainerIP: ip, ContainerPort: port, Proto: "tcp", Calico: hasCaliChain(ctx, fam)}
	if r.Match.Proto != nil {
		p.Proto = *r.Match.Proto
	}
	if len(r.Match.Dst) == 1 && !anyAddr(r.Match.Dst) && !r.Match.DstNeg {
		p.BindIP = strings.SplitN(r.Match.Dst[0], "/", 2)[0]
	}
	p.resolve(ctx)
	return p, true
}

// loopbackBind cho biết rule DNAT chỉ áp cho địa chỉ loopback (bind 127.0.0.1: không phơi ra ngoài).
func loopbackBind(r *model.Rule) bool {
	if len(r.Match.Dst) == 0 || r.Match.DstNeg {
		return false
	}
	lo := mustSet("127.0.0.0/8", "::1/128")
	s, err := netset.FromStrings(r.Match.Dst)
	return err == nil && !s.Empty() && lo.Covers(s)
}

// hasCaliChain cho biết ruleset của family có chain cali-* (Calico).
func hasCaliChain(ctx *Context, fam string) bool {
	return anyChainPrefix(ctx, fam, "cali-")
}

// anyChainPrefix cho biết có chain của family bắt đầu bằng tiền tố.
func anyChainPrefix(ctx *Context, fam, prefix string) bool {
	for i := range ctx.In.Rulesets {
		for _, c := range ctx.In.Rulesets[i].Chains {
			if (c.Family == fam || c.Family == "inet") && strings.HasPrefix(c.Name, prefix) {
				return true
			}
		}
	}
	return false
}

// resolve tính tập nguồn cuối: tập sau PREROUTING, rồi thu hẹp theo FORWARD nếu xác định được đường.
func (p *PublishPath) resolve(ctx *Context) {
	s, partial, notes := effectiveSources(p.Fam, p.Reach)
	in := s
	if len(forwardBases(ctx, p.Fam)) == 0 || p.cniLocal(ctx) {
		p.CNIUnknown = true
	} else {
		var fp bool
		s, fp = p.forwardSources(ctx, s)
		partial = partial || fp
	}
	p.Narrowed = !s.Covers(netset.All(p.Fam)) && !in.Empty()
	p.Notes = notes
	p.Src = ClassifySet(ctx, p.Fam, s, partial || p.CNIUnknown, notes, p.Visit)
}

// cniLocal cho biết đích DNAT nằm trong mạng của một interface CNI trên chính máy này (pod cùng node).
func (p *PublishPath) cniLocal(ctx *Context) bool {
	for _, ifc := range ctx.In.Context.Interfaces {
		if !hasAnyPrefix(ifc.Name, cniPrefixes) {
			continue
		}
		for _, a := range ifc.Addrs {
			if pf, err := netip.ParsePrefix(a.Cidr); err == nil && pf.Contains(p.ContainerIP) {
				return true
			}
		}
	}
	return false
}

// hasAnyPrefix cho biết s bắt đầu bằng một trong các tiền tố.
func hasAnyPrefix(s string, prefixes []string) bool {
	for _, x := range prefixes {
		if strings.HasPrefix(s, x) {
			return true
		}
	}
	return false
}

// forwardSources đi hook forward với gói thăm dò (đích container, kết nối mới) và trả tập nguồn còn lại của s.
func (p *PublishPath) forwardSources(ctx *Context, s netset.PrefixSet) (netset.PrefixSet, bool) {
	visits, partial := specializeForward(ctx, p)
	acc, drop := netset.FromPrefixes(nil), netset.FromPrefixes(nil)
	for _, vr := range reach.Analyze(visits, p.Fam) {
		src, part, _ := effectiveSources(p.Fam, vr)
		switch vr.Visit.Rule.Verdict.Kind {
		case "accept":
			acc, partial = acc.Union(src), partial || part
		case "drop", "reject":
			if dropExact(vr.Visit) {
				drop = drop.Union(src)
			} else {
				partial = true
			}
		}
	}
	out := s.Intersect(acc)
	if forwardPolicyAccepts(ctx, p.Fam) {
		out = out.Union(s.Subtract(acc).Subtract(drop))
	}
	return out, partial
}

// dropExact cho biết rule DROP/REJECT và các lệnh jump trên đường đi được mô hình hoá đủ chính xác để thu hẹp tập nguồn.
func dropExact(v walk.Visit) bool {
	for _, r := range pathRules(v) {
		if r.MatchPrecision != "exact" || r.Match.SrcSet != nil || len(r.Match.UnmodeledMatches) > 0 {
			return false
		}
	}
	return true
}

// forwardPolicyAccepts cho biết mọi base chain filter FORWARD đều có policy ACCEPT (hoặc không đặt).
func forwardPolicyAccepts(ctx *Context, fam string) bool {
	for _, c := range forwardBases(ctx, fam) {
		if c.Policy != nil && !strings.EqualFold(*c.Policy, "accept") {
			return false
		}
	}
	return true
}

// k8sExternalPrefixes là tiền tố chain của kube-proxy mà đường đi qua chúng nghĩa là dịch vụ phơi ra ngoài node.
var k8sExternalPrefixes = []string{"KUBE-NODEPORTS", "KUBE-FW-", "KUBE-EXT-"}

// publishKind phân loại đường DNAT theo tên chain trên đường đi.
func publishKind(v walk.Visit) string {
	kube := false
	names := []string{v.Chain.Name}
	for _, st := range v.Path {
		names = append(names, st.Chain)
	}
	for _, n := range names {
		if hasAnyPrefix(n, k8sExternalPrefixes) {
			return "k8s"
		}
		kube = kube || strings.HasPrefix(n, "KUBE-")
	}
	if kube {
		return "internal"
	}
	return "docker"
}
