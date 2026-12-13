package policy

import (
	"net/netip"
	"path"
	"sort"

	"itablev2/engine/internal/model"
)

// Ipv6Bypass là policy IPV6-BYPASS: ip6 INPUT không có tường lửa trong khi có dịch vụ nghe IPv6 (D-042, D-148).
type Ipv6Bypass struct{}

// Code trả mã policy.
func (*Ipv6Bypass) Code() string { return "IPV6-BYPASS" }

// Required trả section bắt buộc; ruleset ip6 `empty` vẫn dùng được (nghĩa là không có rule).
func (*Ipv6Bypass) Required() []string { return []string{SecRulesetIP6, SecListen, SecInterfaces} }

// OriginScope: xét chain, không theo rule.
func (*Ipv6Bypass) OriginScope() []string { return nil }

// DependsOnReach: chỉ phụ thuộc cấu trúc chain, không dùng reach.
func (*Ipv6Bypass) DependsOnReach(string) bool { return false }

// Evaluate trả một finding khi đủ ba điều kiện D-042.
func (p *Ipv6Bypass) Evaluate(ctx *Context) []model.Finding {
	if !ip6InputOpen(ctx) || ctx.In.Context.Sysctl.DisableIPv6 != nil && *ctx.In.Context.Sysctl.DisableIPv6 == 1 {
		return []model.Finding{}
	}
	socks := v6Sockets(ctx)
	addrs, global := v6Addresses(ctx)
	if len(socks) == 0 || len(addrs) == 0 {
		return []model.Finding{}
	}
	sev := "low"
	if global {
		sev = "high"
	}
	ev := append(socks, addrs...)
	ev = append(ev, disableNote(ctx))
	ch := p.subject(ctx)
	return []model.Finding{ctx.ChainFinding(p.Code(), sev, "full", ch, "IPv6 không có tường lửa trong khi có dịch vụ nghe IPv6", ev)}
}

// subject chọn chain gắn finding giống NO-FINAL-DROP (để ghép chính/phụ, D-148); không có chain thì dùng chain ảo ip6|filter|INPUT.
func (p *Ipv6Bypass) subject(ctx *Context) *model.Chain {
	if bases := ctx.Walkers["ip6"].BaseChains("input"); len(bases) > 0 {
		return pickChain(bases)
	}
	return &model.Chain{Family: "ip6", Table: "filter", Name: "INPUT"}
}

// ip6InputOpen cho biết luồng ip6 hook input (gồm chain inet) không có rule nào và mọi base chain policy ACCEPT.
func ip6InputOpen(ctx *Context) bool {
	for _, c := range ctx.Walkers["ip6"].BaseChains("input") {
		if nonFilterTables[c.Table] {
			continue
		}
		if len(c.Rules) > 0 || c.PolicyName() == "DROP" {
			return false
		}
	}
	return true
}

// v6Sockets liệt kê socket nghe IPv6 (không phải ::1) thành evidence listen_socket.
func v6Sockets(ctx *Context) []model.Evidence {
	seen := map[string]bool{}
	ev := []model.Evidence{}
	for _, l := range ctx.In.Context.Listens {
		if !listenOnFamily(l, "ip6") {
			continue
		}
		d := l.Proto + "/" + itoa(l.Port)
		if l.Exe != nil {
			d += " " + path.Base(*l.Exe)
		}
		if !seen[d] {
			seen[d] = true
			ev = append(ev, model.Evidence{Kind: "listen_socket", Detail: d})
		}
	}
	sort.Slice(ev, func(i, j int) bool { return ev[i].Detail < ev[j].Detail })
	return ev
}

// v6Addresses liệt kê địa chỉ IPv6 scope khác host; global=true nếu có địa chỉ scope global.
func v6Addresses(ctx *Context) (ev []model.Evidence, global bool) {
	for _, ifc := range ctx.In.Context.Interfaces {
		for _, a := range ifc.Addrs {
			if a.Family != "ip6" {
				continue
			}
			sc := addrScope(a)
			if sc == "host" {
				continue
			}
			global = global || sc == "global"
			ev = append(ev, model.Evidence{Kind: "address", Detail: ifc.Name + " " + a.Cidr + " (" + sc + ")"})
		}
	}
	return ev, global
}

// addrScope trả scope của địa chỉ; thiếu scope thì suy từ địa chỉ (::1 host, fe80::/10 link, còn lại global).
func addrScope(a model.Addr) string {
	if a.Scope != nil && *a.Scope != "" {
		return *a.Scope
	}
	pf, err := netip.ParsePrefix(a.Cidr)
	switch {
	case err != nil:
		return "global"
	case pf.Addr().IsLoopback():
		return "host"
	case pf.Addr().IsLinkLocalUnicast():
		return "link"
	}
	return "global"
}

// disableNote ghi giá trị disable_ipv6 (hoặc unknown khi sysctl null).
func disableNote(ctx *Context) model.Evidence {
	if v := ctx.In.Context.Sysctl.DisableIPv6; v != nil {
		return model.Evidence{Kind: "note", Detail: "disable_ipv6: " + itoa(*v)}
	}
	return model.Evidence{Kind: "note", Detail: "disable_ipv6: unknown"}
}
