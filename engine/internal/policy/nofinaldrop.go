package policy

import (
	"net/netip"
	"path"
	"sort"

	"itablev2/engine/internal/model"
	"itablev2/engine/internal/netset"
	"itablev2/engine/internal/walk"
)

// NoFinalDrop là policy NO-FINAL-DROP: chain INPUT không có DROP/REJECT tổng quát cuối (D-040, D-042).
type NoFinalDrop struct{}

// Code trả mã policy.
func (*NoFinalDrop) Code() string { return "NO-FINAL-DROP" }

// Required trả section bắt buộc; listen chỉ làm evidence (ip6 chỉ xét khi section ip6 dùng được).
func (*NoFinalDrop) Required() []string { return []string{SecRulesetIP} }

// OriginScope: xét chain, không theo rule.
func (*NoFinalDrop) OriginScope() []string { return nil }

// DependsOnReach: NO-FINAL-DROP là kiểm tra cấu trúc chain, chỉ partial khi đúng table thiếu (D-152).
func (*NoFinalDrop) DependsOnReach(string) bool { return false }

// Evaluate kiểm từng family có base chain hook input.
func (p *NoFinalDrop) Evaluate(ctx *Context) []model.Finding {
	out := []model.Finding{}
	seen := map[string]bool{}
	for _, fam := range []string{"ip", "ip6"} {
		if fam == "ip6" && !statusOK(ctx.In.SectionStatus[SecRulesetIP6]) {
			continue
		}
		f, ok := p.familyFinding(ctx, fam)
		if ok && !seen[f.FindingKey] {
			seen[f.FindingKey] = true
			out = append(out, f)
		}
	}
	return out
}

// familyFinding trả finding nếu hook input của family không đạt.
func (p *NoFinalDrop) familyFinding(ctx *Context, fam string) (model.Finding, bool) {
	w := ctx.Walkers[fam]
	bases := w.BaseChains("input")
	if len(bases) == 0 {
		return model.Finding{}, false
	}
	for _, c := range bases {
		if chainPasses(c) {
			return model.Finding{}, false
		}
	}
	ch := pickChain(bases)
	ev := listenEvidence(ctx, fam, w)
	return ctx.ChainFinding(p.Code(), "high", "full", ch, "Chain INPUT không có DROP/REJECT tổng quát ở cuối", ev), true
}

// pickChain chọn chain gắn finding: ưu tiên bảng filter, rồi base chain đầu tiên.
func pickChain(bases []*model.Chain) *model.Chain {
	for _, c := range bases {
		if c.Table == "filter" {
			return c
		}
	}
	return bases[0]
}

// chainPasses cho biết base chain đạt: policy DROP hoặc rule cuối là DROP/REJECT không điều kiện (D-040).
func chainPasses(c *model.Chain) bool {
	if c.PolicyName() == "DROP" {
		return true
	}
	if n := len(c.Rules); n > 0 {
		last := &c.Rules[n-1]
		k := last.Verdict.Kind
		return (k == "drop" || k == "reject") && unconditional(last)
	}
	return false
}

// unconditional cho biết rule không có bất kỳ điều kiện nào.
func unconditional(r *model.Rule) bool {
	m := &r.Match
	if r.MatchPrecision != "exact" || len(m.UnmodeledMatches) > 0 {
		return false
	}
	return m.Src == nil && m.Dst == nil && m.SrcSet == nil && m.DstSet == nil && m.SrcRangeRaw == nil &&
		m.DstRangeRaw == nil && m.Proto == nil && m.Sport == nil && m.Dport == nil && m.AnyPort == nil &&
		m.IcmpType == nil && m.TCPFlags == nil && m.InIf == nil && m.OutIf == nil && m.PhysdevIn == nil &&
		m.PhysdevOut == nil && m.State == nil && m.SrcType == nil && m.DstType == nil && m.MacSource == nil &&
		m.PktType == nil && m.Limit == nil && !m.SrcNeg && !m.DstNeg && !m.ProtoNeg
}

// listenEvidence liệt kê socket nghe lọt xuống policy ACCEPT (D-042); thiếu section thì ghi `listen: unknown`.
func listenEvidence(ctx *Context, fam string, w *walk.Walker) []model.Evidence {
	if !statusOK(ctx.In.SectionStatus[SecListen]) {
		return []model.Evidence{{Kind: "note", Detail: "listen: unknown"}}
	}
	visits, _ := w.Visits("input")
	seen := map[string]bool{}
	ev := []model.Evidence{}
	for _, l := range ctx.In.Context.Listens {
		if !listenOnFamily(l, fam) || blocked(visits, l) {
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

// listenOnFamily áp quy tắc bind/family của D-025.
func listenOnFamily(l model.Listen, fam string) bool {
	switch l.BindAddr {
	case "*", "0.0.0.0", "::", "[::]":
		return wildcardFamily(l, fam)
	}
	a, err := netip.ParseAddr(l.BindAddr)
	if err != nil || a.IsLoopback() {
		return false
	}
	return (fam == "ip6") == a.Is6()
}

// wildcardFamily quyết định socket bind `*`/`::` thuộc family nào (dual-stack tính cả hai).
func wildcardFamily(l model.Listen, fam string) bool {
	v6 := l.BindAddr == "::" || l.BindAddr == "[::]" || (l.Family != nil && *l.Family == "ip6")
	if !v6 {
		return fam == "ip"
	}
	if fam == "ip6" {
		return true
	}
	return l.V6only == nil || !*l.V6only
}

// blocked cho biết có rule DROP/REJECT chặn kín (mọi nguồn) proto/port của socket.
func blocked(visits []walk.Visit, l model.Listen) bool {
	for _, v := range visits {
		if k := v.Rule.Verdict.Kind; k != "drop" && k != "reject" {
			continue
		}
		if coversListen(v, l) {
			return true
		}
	}
	return false
}

// coversListen kiểm mọi rule trên đường đi (jump + rule) có điều kiện chỉ gồm proto/dport/dst khớp socket.
func coversListen(v walk.Visit, l model.Listen) bool {
	for _, r := range append(append([]*model.Rule(nil), v.Jumps...), v.Rule) {
		m := &r.Match
		if r.MatchPrecision != "exact" || len(m.UnmodeledMatches) > 0 || m.Src != nil || m.SrcNeg || m.SrcSet != nil ||
			m.SrcRangeRaw != nil || m.InIf != nil || m.State != nil || m.Sport != nil || m.AnyPort != nil || m.ProtoNeg || m.PortNeg {
			return false
		}
		if m.Proto != nil && *m.Proto != l.Proto {
			return false
		}
		if m.Dport != nil && !netset.NewPortSet(m.Dport).Contains(l.Port) {
			return false
		}
		if !dstCovers(m, l) {
			return false
		}
	}
	return true
}

// dstCovers kiểm điều kiện đích của rule chặn với địa chỉ bind cụ thể của socket.
func dstCovers(m *model.Match, l model.Listen) bool {
	if m.Dst == nil {
		return true
	}
	a, err := netip.ParseAddr(l.BindAddr)
	if err != nil || m.DstNeg {
		return false
	}
	set, err := netset.FromStrings(m.Dst)
	return err == nil && set.Contains(a)
}
