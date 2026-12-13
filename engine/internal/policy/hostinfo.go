package policy

import (
	"path"
	"strings"

	"itablev2/engine/internal/model"
	"itablev2/engine/internal/policyconfig"
	"itablev2/engine/internal/reach"
	"itablev2/engine/internal/walk"
)

// nonFilterTables là các bảng iptables không quyết định việc cho phép chuyển tiếp.
var nonFilterTables = map[string]bool{"mangle": true, "raw": true, "nat": true, "security": true}

// familiesOf trả các family mà chain áp dụng: chain `inet` áp cho cả ip và ip6 (D-149).
func familiesOf(ch *model.Chain) []string {
	if ch.Family == "inet" {
		return []string{"ip", "ip6"}
	}
	return []string{ch.Family}
}

// activeFamilies trả các family có section ruleset runtime dùng được.
func activeFamilies(ctx *Context) []string {
	out := []string{"ip"}
	if statusOK(ctx.In.SectionStatus[SecRulesetIP6]) {
		out = append(out, "ip6")
	}
	return out
}

// IsK8sHost cho biết host k8s/Calico: có process kubelet hoặc chain KUBE-*/cali-* trong ruleset của family (D-147).
func IsK8sHost(ctx *Context, fam string) bool {
	for _, p := range ctx.In.Context.Processes {
		if path.Base(p.Exe) == "kubelet" {
			return true
		}
	}
	for i := range ctx.In.Rulesets {
		for j := range ctx.In.Rulesets[i].Chains {
			c := &ctx.In.Rulesets[i].Chains[j]
			if (c.Family == fam || c.Family == "inet") && (strings.HasPrefix(c.Name, "KUBE-") || strings.HasPrefix(c.Name, "cali-")) {
				return true
			}
		}
	}
	return false
}

// ForwardEnabled trả giá trị bật/tắt chuyển tiếp của family (ip_forward cho ip, ipv6_forward cho ip6) và known=false khi sysctl null.
func ForwardEnabled(ctx *Context, fam string) (on bool, known bool) {
	v := ctx.In.Context.Sysctl.IPForward
	if fam == "ip6" {
		v = ctx.In.Context.Sysctl.IPv6Forward
	}
	if v == nil {
		return true, false
	}
	return *v != 0, true
}

// forwardBases trả base chain hook forward của family, bỏ bảng không quyết định chuyển tiếp (mangle, raw, nat, security).
func forwardBases(ctx *Context, fam string) []*model.Chain {
	var out []*model.Chain
	for _, c := range ctx.Walkers[fam].BaseChains("forward") {
		if !nonFilterTables[c.Table] {
			out = append(out, c)
		}
	}
	return out
}

// ForwardResults trả kết quả reach của các Visit hook forward của family (tính một lần cho mỗi Context).
func ForwardResults(ctx *Context, fam string) []reach.VisitResult {
	if r, ok := ctx.fwd[fam]; ok {
		return r
	}
	visits, _ := ctx.Walkers[fam].Visits("forward")
	res := reach.Analyze(visits, fam)
	if ctx.fwd == nil {
		ctx.fwd = map[string][]reach.VisitResult{}
	}
	ctx.fwd[fam] = res
	return res
}

// pathRules trả mọi rule trên đường đi của Visit: các lệnh jump rồi rule.
func pathRules(v walk.Visit) []*model.Rule {
	return append(append([]*model.Rule(nil), v.Jumps...), v.Rule)
}

// anyAddr cho biết danh sách địa chỉ không giới hạn (nil, 0.0.0.0/0 hoặc ::/0).
func anyAddr(a []string) bool {
	if a == nil {
		return true
	}
	for _, s := range a {
		if s == "0.0.0.0/0" || s == "::/0" {
			return true
		}
	}
	return false
}

// addrRestricted cho biết điều kiện địa chỉ (list, set, range, phủ định) giới hạn gói tin.
func addrRestricted(list []string, neg bool, set, rng *string) bool {
	return (list != nil && !anyAddr(list)) || neg || set != nil || rng != nil
}

// srcDstRestricted cho biết có rule nào trên đường đi giới hạn -s hoặc -d.
func srcDstRestricted(rs []*model.Rule) bool {
	for _, r := range rs {
		m := &r.Match
		if addrRestricted(m.Src, m.SrcNeg, m.SrcSet, m.SrcRangeRaw) || addrRestricted(m.Dst, m.DstNeg, m.DstSet, m.DstRangeRaw) {
			return true
		}
	}
	return false
}

// stateEstablishedOnly cho biết có rule trên đường đi giới hạn state ⊆ {ESTABLISHED, RELATED}.
func stateEstablishedOnly(rs []*model.Rule) bool {
	for _, r := range rs {
		st := r.Match.State
		if len(st) == 0 || r.Match.StateNeg {
			continue
		}
		only := true
		for _, s := range st {
			if s != "ESTABLISHED" && s != "RELATED" {
				only = false
			}
		}
		if only {
			return true
		}
	}
	return false
}

// ifaces trả tên interface vào và ra hiệu lực (không phủ định) trên đường đi; negIn/negOut báo có phủ định.
func ifaces(rs []*model.Rule) (in, out string, neg bool) {
	for _, r := range rs {
		m := &r.Match
		if m.InIf != nil {
			in, neg = *m.InIf, neg || m.InIfNeg
		}
		if m.OutIf != nil {
			out, neg = *m.OutIf, neg || m.OutIfNeg
		}
	}
	return in, out, neg
}

// UnrestrictedAccept cho biết Visit ACCEPT không giới hạn nguồn/đích và không thuộc ngoại lệ D-143
// (state chỉ ESTABLISHED/RELATED, -i = -o, interface ảo).
func UnrestrictedAccept(v walk.Visit, cfg *policyconfig.Config) bool {
	rs := pathRules(v)
	if srcDstRestricted(rs) || stateEstablishedOnly(rs) {
		return false
	}
	in, out, _ := ifaces(rs)
	if in != "" && in == out {
		return false
	}
	return !(in != "" && cfg.MatchVirtualIface(in)) && !(out != "" && cfg.MatchVirtualIface(out))
}
