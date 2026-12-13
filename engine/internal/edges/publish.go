package edges

import (
	"net/netip"
	"strconv"
	"strings"

	"itablev2/engine/internal/model"
	"itablev2/engine/internal/netset"
	"itablev2/engine/internal/walk"
)

// dnatTarget là đích viết lại của một rule DNAT.
type dnatTarget struct {
	ip   netip.Addr
	port int
}

// parseDnat đọc `to-destination` dạng ip hoặc ip:port; thiếu port thì lấy port đầu của dport rule.
func parseDnat(r *model.Rule) (dnatTarget, bool) {
	s := r.Verdict.Option("to-destination")
	if s == "" {
		return dnatTarget{}, false
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return dnatTarget{ap.Addr(), int(ap.Port())}, true
	}
	host, port := s, 0
	if i := strings.LastIndex(s, ":"); i > 0 && strings.Count(s, ":") == 1 {
		host = s[:i]
		port, _ = strconv.Atoi(s[i+1:])
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return dnatTarget{}, false
	}
	if port == 0 && len(r.Match.Dport) > 0 {
		port = r.Match.Dport[0][0]
	}
	return dnatTarget{a, port}, true
}

// publishEdges ghép DNAT ở prerouting với ACCEPT ở forward tới cùng container_ip:port.
func (c *computer) publishEdges() []model.Edge {
	pre, _ := c.w.Visits("prerouting")
	fwd, _ := c.w.Visits("forward")
	var out []model.Edge
	for _, d := range pre {
		r := d.Rule
		if r.Occurrence != 1 || !strings.EqualFold(r.Verdict.TargetName(), "DNAT") {
			continue
		}
		t, ok := parseDnat(r)
		if !ok || LoopbackOnly(r) {
			continue
		}
		for _, f := range fwd {
			if e, ok := c.publishEdge(d, f, t); ok {
				out = append(out, e)
			}
		}
	}
	return out
}

// publishEdge dựng cạnh publish nếu rule forward f chấp nhận đích t của DNAT d.
func (c *computer) publishEdge(d, f walk.Visit, t dnatTarget) (model.Edge, bool) {
	fr := f.Rule
	if fr.Verdict.Kind != "accept" || fr.Occurrence != 1 || fr.Match.Dst == nil || fr.Match.Dport == nil {
		return model.Edge{}, false
	}
	set, err := netset.FromStrings(fr.Match.Dst)
	if err != nil || !set.Contains(t.ip) || !netset.NewPortSet(fr.Match.Dport).Contains(t.port) {
		return model.Edge{}, false
	}
	if fr.Match.Proto != nil && d.Rule.Match.Proto != nil && *fr.Match.Proto != *d.Rule.Match.Proto {
		return model.Edge{}, false
	}
	ac := effective(f, c.family)
	dc := effective(d, c.family)
	st := &accState{src: dc.src.Intersect(ac.src), ports: netset.NewPortSet(d.Rule.Match.Dport), uncertain: ac.uncertain || dc.uncertain}
	if st.src.Empty() {
		return model.Edge{}, false
	}
	ac.proto = dc.proto
	e := c.makeEdge("publish", visitInfo{v: f, c: ac}, st)
	e.Src = nilIfAll(st.src, c.family)
	e.PublishTarget = &model.PublishTarget{ContainerIP: t.ip.String(), ContainerPort: t.port, ContainerName: c.containerName(t)}
	if d.Rule.Match.Dport == nil {
		e.Dport = nil
	}
	return e, true
}

// nilIfAll trả nil khi tập là toàn bộ family (nghĩa là mọi nguồn).
func nilIfAll(s netset.PrefixSet, family string) []string {
	if s.Covers(netset.All(family)) {
		return nil
	}
	return s.Strings()
}

// containerName tìm tên container trong context.docker_publish theo container_ip:port.
func (c *computer) containerName(t dnatTarget) *string {
	for _, d := range c.in.Context.DockerPublish {
		if d.ContainerIP != nil && d.ContainerPort != nil && *d.ContainerIP == t.ip.String() && *d.ContainerPort == t.port {
			return d.ContainerName
		}
	}
	return nil
}

// ParseDnat đọc đích viết lại của rule DNAT (ip, port); ok=false nếu không có `to-destination` hợp lệ.
func ParseDnat(r *model.Rule) (netip.Addr, int, bool) {
	t, ok := parseDnat(r)
	return t.ip, t.port, ok
}

// LoopbackOnly cho biết rule chỉ áp cho địa chỉ đích loopback (bind 127.0.0.1: không phơi ra ngoài, không có cạnh publish).
func LoopbackOnly(r *model.Rule) bool {
	if len(r.Match.Dst) == 0 || r.Match.DstNeg {
		return false
	}
	s, err := netset.FromStrings(r.Match.Dst)
	if err != nil || s.Empty() {
		return false
	}
	lo, _ := netset.FromStrings([]string{"127.0.0.0/8", "::1/128"})
	return lo.Covers(s)
}
