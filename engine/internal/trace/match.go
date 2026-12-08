package trace

import (
	"net/netip"
	"strings"

	"itablev2/engine/internal/model"
	"itablev2/engine/internal/netset"
)

// verdictOf là kết quả một điều kiện: trạng thái và lý do khi Unknown.
type verdictOf struct {
	t      Tri
	reason string
}

var (
	vYes = verdictOf{t: Yes}
	vNo  = verdictOf{t: No}
)

// unknownBecause tạo kết quả Unknown kèm lý do.
func unknownBecause(reason string) verdictOf { return verdictOf{t: Unknown, reason: reason} }

// boolV đổi bool sang Yes/No.
func boolV(b bool) verdictOf {
	if b {
		return vYes
	}
	return vNo
}

// matchRule khớp rule với gói theo ba trạng thái; có điều kiện No thì No, còn lại có Unknown thì Unknown.
func matchRule(r *model.Rule, p Packet, h hookCtx) (Tri, string) {
	m := &r.Match
	conds := []verdictOf{
		matchProto(m, p),
		matchAddr(m.Src, m.SrcNeg, m.SrcSet != nil || m.SrcRangeRaw != nil, p.Src),
		matchAddr(m.Dst, m.DstNeg, m.DstSet != nil || m.DstRangeRaw != nil, p.Dst),
		matchPorts(m, p),
		matchIf(m, p, h),
		matchState(m),
		matchOpaque(r),
	}
	reason := ""
	unknown := false
	for _, c := range conds {
		if c.t == No {
			return No, ""
		}
		if c.t == Unknown && !unknown {
			unknown, reason = true, c.reason
		}
	}
	if unknown {
		return Unknown, reason
	}
	return Yes, ""
}

// matchProto so proto của rule với gói.
func matchProto(m *model.Match, p Packet) verdictOf {
	if m.Proto == nil {
		return vYes
	}
	return boolV(strings.EqualFold(*m.Proto, p.Proto) != m.ProtoNeg)
}

// matchAddr so địa chỉ với danh sách CIDR (nil = mọi địa chỉ); unresolved = rule dùng ipset/range thô.
func matchAddr(list []string, neg, unresolved bool, a netip.Addr) verdictOf {
	if unresolved {
		return unknownBecause("unresolved_address")
	}
	if list == nil {
		return vYes
	}
	set, err := netset.FromStrings(list)
	if err != nil {
		return unknownBecause("unresolved_address")
	}
	return boolV(set.Contains(a) != neg)
}

// matchPorts so dport/sport/any_port; gói không có port (icmp) gặp dport của rule thì No.
func matchPorts(m *model.Match, p Packet) verdictOf {
	if m.AnyPort != nil {
		if p.Dport == nil {
			return vNo
		}
		return unknownBecause("any_port")
	}
	if m.Dport != nil {
		if p.Dport == nil {
			return vNo
		}
		if netset.NewPortSet(m.Dport).Contains(*p.Dport) == m.PortNeg {
			return vNo
		}
	}
	if m.Sport != nil {
		if p.Sport == nil {
			return unknownBecause("sport_unknown")
		}
		if netset.NewPortSet(m.Sport).Contains(*p.Sport) == m.PortNeg {
			return vNo
		}
	}
	return vYes
}

// matchIf so interface vào/ra; out_if ở hook forward/postrouting/output luôn Unknown (không suy từ route).
func matchIf(m *model.Match, p Packet, h hookCtx) verdictOf {
	if m.InIf != nil {
		if p.InIf == "" {
			return unknownBecause("in_if_unknown")
		}
		if ifMatch(*m.InIf, p.InIf) == m.InIfNeg {
			return vNo
		}
	}
	if m.OutIf != nil && !h.OutIfKnown && (h.Hook == "forward" || h.Hook == "postrouting" || h.Hook == "output") {
		return unknownBecause("out_if_unknown")
	}
	return vYes
}

// ifMatch so tên interface; hậu tố '+' khớp theo tiền tố.
func ifMatch(pattern, name string) bool {
	if strings.HasSuffix(pattern, "+") {
		return strings.HasPrefix(name, strings.TrimSuffix(pattern, "+"))
	}
	return pattern == name
}

// matchState giả định gói mở kết nối (state = NEW).
func matchState(m *model.Match) verdictOf {
	if m.State == nil {
		return vYes
	}
	hasNew := false
	for _, s := range m.State {
		if s == "NEW" {
			hasNew = true
		}
	}
	return boolV(hasNew != m.StateNeg)
}

// matchOpaque trả Unknown cho điều kiện chưa mô hình hoá hoặc rule không chính xác.
func matchOpaque(r *model.Rule) verdictOf {
	m := &r.Match
	if r.MatchPrecision == "over_approx" {
		return unknownBecause("over_approx")
	}
	if r.MatchPrecision == "unknown" {
		return unknownBecause("unknown_precision")
	}
	if len(m.UnmodeledMatches) > 0 || m.TCPFlags != nil || m.IcmpType != nil || m.MacSource != nil || m.PktType != nil ||
		m.Limit != nil || m.PhysdevIn != nil || m.PhysdevOut != nil || m.SrcType != nil || m.DstType != nil {
		return unknownBecause("unmodeled")
	}
	return vYes
}
