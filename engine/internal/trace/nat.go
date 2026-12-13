package trace

import (
	"net/netip"
	"strconv"
	"strings"

	"itablev2/engine/internal/model"
)

// localAddrs trả các địa chỉ của server: phần host của Interfaces[].Addrs[].Cidr cùng loopback.
func localAddrs(in model.EngineInput) map[netip.Addr]bool {
	out := map[netip.Addr]bool{netip.MustParseAddr("127.0.0.1"): true, netip.IPv6Loopback(): true}
	for _, ifc := range in.Context.Interfaces {
		for _, a := range ifc.Addrs {
			if pf, err := netip.ParsePrefix(a.Cidr); err == nil {
				out[pf.Addr()] = true
			} else if ad, err := netip.ParseAddr(a.Cidr); err == nil {
				out[ad] = true
			}
		}
	}
	return out
}

// isLocal cho biết địa chỉ thuộc server (kể cả mọi địa chỉ loopback).
func isLocal(a netip.Addr, local map[netip.Addr]bool) bool {
	return a.IsLoopback() || local[a]
}

// direction trả hướng của gói: input (đích là local), output (nguồn là local), forward.
func direction(p Packet, local map[netip.Addr]bool) string {
	switch {
	case isLocal(p.Dst, local):
		return "input"
	case isLocal(p.Src, local):
		return "output"
	}
	return "forward"
}

// natAction trả tên Action của rule NAT.
func natAction(rule *model.Rule) string {
	switch strings.ToUpper(rule.Verdict.TargetName()) {
	case "DNAT":
		return "dnat"
	case "REDIRECT":
		return "redirect"
	case "SNAT":
		return "snat"
	case "MASQUERADE":
		return "masquerade"
	}
	return "nat"
}

// applyPrerouting chạy hook prerouting; DNAT/REDIRECT khớp sẽ viết lại gói. Verdict để ở r.verdict.
func (r *runner) applyPrerouting(p Packet, nat *NATInfo) (Packet, error) {
	r.nat = nat
	v, err := r.runHook("prerouting", p)
	r.verdict = v
	return r.pkt, err
}

// recordPostrouting chạy hook postrouting; SNAT/MASQUERADE chỉ ghi nhận vào nat. Verdict để ở r.verdict.
func (r *runner) recordPostrouting(p Packet, nat *NATInfo) error {
	r.nat = nat
	v, err := r.runHook("postrouting", p)
	r.verdict = v
	return err
}

// applyNat áp dụng NAT của rule đã khớp; trả true nếu rule kết thúc base chain hiện tại.
func (r *runner) applyNat(c *model.Chain, rule *model.Rule) bool {
	target := strings.ToUpper(rule.Verdict.TargetName())
	switch {
	case (target == "DNAT" || target == "REDIRECT") && (r.hook == "prerouting" || r.hook == "output"):
		r.steps = append(r.steps, r.step(c, rule, natAction(rule), "matched"))
		if target == "DNAT" {
			r.dnat(rule)
		} else {
			r.redirect(rule)
		}
		return true
	case (target == "SNAT" || target == "MASQUERADE") && (r.hook == "postrouting" || r.hook == "input"):
		r.steps = append(r.steps, r.step(c, rule, natAction(rule), "matched"))
		r.recordSnat(rule, target)
		return true
	}
	return false
}

// dnat viết lại đích theo `to-destination` (ip hoặc ip:port); không parse được thì giữ gói và ghi lý do.
func (r *runner) dnat(rule *model.Rule) {
	s := rule.Verdict.Option("to-destination")
	ap, err := netip.ParseAddrPort(s)
	if err != nil {
		a, err2 := netip.ParseAddr(s)
		if err2 != nil {
			r.reasons["dnat_target_unparsable"] = true
			return
		}
		ap = netip.AddrPortFrom(a, 0)
	}
	r.pkt.Dst = ap.Addr()
	if ap.Port() != 0 {
		port := int(ap.Port())
		r.pkt.Dport = &port
	}
	r.natInfo().DnatTo = s
}

// redirect viết lại đích thành địa chỉ local nhỏ nhất (xác định) và port từ `to-ports`.
func (r *runner) redirect(rule *model.Rule) {
	dst, ok := r.redirectAddr()
	if !ok {
		r.reasons["redirect_target_unknown"] = true
		return
	}
	r.pkt.Dst = dst
	text := dst.String()
	if ports := rule.Verdict.Option("to-ports"); ports != "" {
		first, _, _ := strings.Cut(ports, "-")
		if n, err := strconv.Atoi(first); err == nil {
			r.pkt.Dport = &n
			text = netip.AddrPortFrom(dst, uint16(n)).String()
		}
	}
	r.natInfo().DnatTo = text
}

// redirectAddr chọn địa chỉ local nhỏ nhất cùng family với gói, ưu tiên địa chỉ không phải loopback.
func (r *runner) redirectAddr() (netip.Addr, bool) {
	var best netip.Addr
	found, bestLoop := false, true
	for a := range r.local {
		if a.Is4() != r.pkt.Dst.Is4() {
			continue
		}
		loop := a.IsLoopback()
		if !found || (bestLoop && !loop) || (loop == bestLoop && a.Less(best)) {
			best, found, bestLoop = a, true, loop
		}
	}
	return best, found
}

// recordSnat ghi nhận SNAT/MASQUERADE mà không đổi gói.
func (r *runner) recordSnat(rule *model.Rule, target string) {
	if target == "MASQUERADE" {
		r.natInfo().Snat = "MASQUERADE"
		return
	}
	r.natInfo().Snat = rule.Verdict.Option("to-source")
}

// natInfo trả NATInfo hiện tại, tạo mới nếu chưa có.
func (r *runner) natInfo() *NATInfo {
	if r.nat == nil {
		r.nat = &NATInfo{}
	}
	return r.nat
}
