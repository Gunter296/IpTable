package policy

import (
	"net/netip"
	"strings"

	"itablev2/engine/internal/model"
	"itablev2/engine/internal/netset"
)

// parseIPRuleSelector tách selector `ip rule` dạng "from X to Y fwmark Z iif I" (khoá và giá trị cách nhau bằng khoảng trắng).
func parseIPRuleSelector(s string) (from, to, fwmark, iif string) {
	f := strings.Fields(s)
	for i := 0; i+1 < len(f); i += 2 {
		switch f[i] {
		case "from":
			from = f[i+1]
		case "to":
			to = f[i+1]
		case "fwmark":
			fwmark = f[i+1]
		case "iif":
			iif = f[i+1]
		}
	}
	return from, to, fwmark, iif
}

// selfAddrs trả các địa chỉ của chính máy (từ interfaces) thuộc family.
func selfAddrs(ctx *Context, fam string) []netip.Addr {
	var out []netip.Addr
	for _, ifc := range ctx.In.Context.Interfaces {
		for _, a := range ifc.Addrs {
			if p, err := netip.ParsePrefix(a.Cidr); err == nil && a.Family == fam {
				out = append(out, p.Addr())
			}
		}
	}
	return out
}

// fromCoversSelf cho biết `from` của ip rule chứa IP của chính máy (D-157); from rỗng hoặc "all" coi là chứa.
func fromCoversSelf(ctx *Context, fam, from string) bool {
	if from == "" || from == "all" {
		return true
	}
	set, err := netset.FromStrings([]string{from})
	if err != nil {
		return false
	}
	for _, a := range selfAddrs(ctx, fam) {
		if set.Contains(a) {
			return true
		}
	}
	return false
}

// routeTables trả tập bảng route dùng được (`main` cùng bảng của ip rule chỉ có from/to) và tập bảng có fwmark/iif chưa mô phỏng.
func routeTables(ctx *Context, fam string) (used, unmodeled map[string]bool) {
	used, unmodeled = map[string]bool{"main": true}, map[string]bool{}
	for _, r := range ctx.In.Context.IPRules {
		if r.Family != fam || r.Table == nil || *r.Table == "local" || *r.Table == "main" {
			continue
		}
		sel := ""
		if r.Selector != nil {
			sel = *r.Selector
		}
		from, _, fwmark, iif := parseIPRuleSelector(sel)
		switch {
		case fwmark != "" || iif != "":
			unmodeled[*r.Table] = true
		case fromCoversSelf(ctx, fam, from):
			used[*r.Table] = true
		}
	}
	return used, unmodeled
}

// routeDst trả prefix đích của route nếu là route nội bộ hợp lệ (có dst cụ thể, không phải /1 hoặc rộng hơn).
func routeDst(rt model.Route, fam string) (netip.Prefix, bool) {
	if rt.Family != fam || rt.Dst == nil || rt.Table == "local" {
		return netip.Prefix{}, false
	}
	set, err := netset.FromStrings([]string{*rt.Dst})
	if err != nil || len(set.Prefixes()) != 1 {
		return netip.Prefix{}, false
	}
	pf := set.Prefixes()[0]
	return pf, pf.Bits() > 1
}

// routeSets trả tập route nội bộ và tập route nằm trong bảng của ip rule có fwmark/iif (chưa mô phỏng được).
func routeSets(ctx *Context, fam string) (internal, unmodeled netset.PrefixSet) {
	used, unmod := routeTables(ctx, fam)
	var in, un []netip.Prefix
	for _, rt := range ctx.In.Context.Routes {
		pf, ok := routeDst(rt, fam)
		if !ok {
			continue
		}
		if used[rt.Table] {
			in = append(in, pf)
		} else if unmod[rt.Table] {
			un = append(un, pf)
		}
	}
	return netset.FromPrefixes(in), netset.FromPrefixes(un)
}

// InternalRoutes trả tập dst của route nội bộ (D-155, D-157) và cờ có policy routing fwmark/iif chưa mô phỏng được.
func InternalRoutes(ctx *Context, fam string) (set netset.PrefixSet, policyRoutingUnknown bool) {
	internal, unmodeled := routeSets(ctx, fam)
	return internal, !unmodeled.Empty()
}
