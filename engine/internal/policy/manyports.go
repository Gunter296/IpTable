package policy

import (
	"fmt"
	"net/netip"
	"sort"

	"itablev2/engine/internal/canon"
	"itablev2/engine/internal/model"
	"itablev2/engine/internal/netset"
)

// sourceBlock là một khối nguồn (IP, CIDR khai báo hoặc khối gộp) cùng port nó được mở theo proto.
type sourceBlock struct {
	Prefix   netip.Prefix
	Ports    map[string]netset.PortSet
	Views    []VisitView
	AllPorts bool
}

// ManyPorts là policy MANY-PORTS: một khối nguồn được mở quá nhiều port (spec aggregate 5.3).
type ManyPorts struct{}

// Code trả mã policy.
func (*ManyPorts) Code() string { return "MANY-PORTS" }

// Required: ruleset runtime.
func (*ManyPorts) Required() []string { return []string{SecRulesetIP} }

// OriginScope: mọi origin.
func (*ManyPorts) OriginScope() []string { return nil }

// DependsOnReach: chỉ cộng port của phần tới được (D-152).
func (*ManyPorts) DependsOnReach(string) bool { return true }

// Evaluate báo mỗi khối nguồn rộng nhất có tổng port của một proto vượt max_ports_per_source.
func (p *ManyPorts) Evaluate(ctx *Context) []model.Finding {
	out := []model.Finding{}
	for _, fam := range activeFamilies(ctx) {
		blocks := buildBlocks(viewsOf(ctx, fam))
		for _, b := range widestExceeding(ctx, blocks) {
			out = append(out, p.finding(ctx, fam, b, blocks))
		}
	}
	return out
}

// buildBlocks dựng khối nguồn từ các prefix của nguồn hiệu lực, mỗi khối cộng port của mọi Visit có nguồn bao trùm nó.
func buildBlocks(views []VisitView) []sourceBlock {
	seen := map[netip.Prefix]bool{}
	var blocks []sourceBlock
	for _, v := range views {
		for _, pf := range v.Prefixes {
			if !seen[pf] {
				seen[pf] = true
				blocks = append(blocks, sourceBlock{Prefix: pf, Ports: map[string]netset.PortSet{}})
			}
		}
	}
	sort.Slice(blocks, func(i, j int) bool { return blockLess(blocks[i].Prefix, blocks[j].Prefix) })
	for _, v := range views {
		for _, q := range v.Prefixes {
			addTo(blocks, q, v)
		}
	}
	return blocks
}

// addTo cộng Visit v vào mọi khối nằm trong prefix q của nguồn (khối đã sắp theo địa chỉ nên chúng liền nhau).
func addTo(blocks []sourceBlock, q netip.Prefix, v VisitView) {
	i := sort.Search(len(blocks), func(i int) bool { return blocks[i].Prefix.Addr().Compare(q.Addr()) >= 0 })
	for ; i < len(blocks) && q.Contains(blocks[i].Prefix.Addr()); i++ {
		if blocks[i].Prefix.Bits() >= q.Bits() {
			blocks[i].add(v)
		}
	}
}

// blockLess sắp khối theo địa chỉ rồi độ rộng (khối rộng trước).
func blockLess(a, b netip.Prefix) bool {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c < 0
	}
	return a.Bits() < b.Bits()
}

// add cộng port của Visit vào khối; Visit ALL-PORTS chỉ đánh dấu khối (không cộng, spec 5.3 mục 3).
func (b *sourceBlock) add(v VisitView) {
	b.Views = append(b.Views, v)
	if v.AllPorts {
		b.AllPorts = true
		return
	}
	for pr, ps := range v.Ports {
		b.Ports[pr] = unionPorts(b.Ports[pr], ps)
	}
}

// exceeds liệt kê các proto có tổng port vượt ngưỡng; rỗng nếu khối có ALL-PORTS.
func (b sourceBlock) exceeds(ctx *Context) []string {
	if b.AllPorts {
		return nil
	}
	var out []string
	for _, pr := range []string{"tcp", "udp"} {
		if b.Ports[pr].Count() > ctx.Cfg.Thresholds.MaxPortsPerSource {
			out = append(out, pr)
		}
	}
	return out
}

// widestExceeding giữ các khối vượt ngưỡng không nằm trong khối rộng hơn cũng vượt ngưỡng (spec 5.3 mục 5).
func widestExceeding(ctx *Context, blocks []sourceBlock) []sourceBlock {
	var over []sourceBlock
	for _, b := range blocks {
		if len(b.exceeds(ctx)) > 0 {
			over = append(over, b)
		}
	}
	var out []sourceBlock
	for _, b := range over {
		nested := false
		for _, c := range over {
			nested = nested || (c.Prefix != b.Prefix && c.Prefix.Bits() <= b.Prefix.Bits() && c.Prefix.Contains(b.Prefix.Addr()))
		}
		if !nested {
			out = append(out, b)
		}
	}
	return out
}

// severity: High nếu khối có phần public (chưa có route nội bộ) hoặc port giao sensitive_ports của proto vượt ngưỡng, ngược lại Medium.
func (b sourceBlock) severity(ctx *Context, fam string, over []string) string {
	internal, _ := routeSets(ctx, fam)
	if !netset.PublicPart(netset.FromPrefixesOne(b.Prefix)).Subtract(internal).Empty() {
		return "high"
	}
	for _, pr := range over {
		if !b.Ports[pr].Intersect(netset.NewPortSet(ctx.Cfg.SensitiveRanges(pr))).Empty() {
			return "high"
		}
	}
	return "medium"
}

// finding dựng finding scope exposure của một khối (subject_key = family|khối).
func (p *ManyPorts) finding(ctx *Context, fam string, b sourceBlock, all []sourceBlock) model.Finding {
	over := b.exceeds(ctx)
	ref, f := b.Prefix.String(), fam
	sk := fam + "|" + ref
	partial := false
	for _, v := range b.Views {
		partial = partial || v.Class.Partial
	}
	conf := "full"
	if partial {
		conf = "partial"
	}
	return model.Finding{
		FindingKey: canon.FindingKey(ctx.In.Server.IP, "MANY-PORTS", sk), PolicyCode: "MANY-PORTS",
		Severity: b.severity(ctx, fam, over), Confidence: conf,
		Subject:  model.Subject{Scope: "exposure", Family: &f, RefName: &ref},
		Message:  fmt.Sprintf("Khối nguồn %s được mở hơn %d port", ref, ctx.Cfg.Thresholds.MaxPortsPerSource),
		Evidence: p.evidence(ctx, b, over, all), Primary: true, SubjectKey: sk,
	}
}

// evidence liệt kê khối, số port và dải rút gọn theo proto, rule góp vào và khối con có port riêng.
func (p *ManyPorts) evidence(ctx *Context, b sourceBlock, over []string, all []sourceBlock) []model.Evidence {
	ev := []model.Evidence{{Kind: "address", Detail: "khối nguồn: " + b.Prefix.String(), Data: map[string]any{"cidrs": []string{b.Prefix.String()}}}}
	for _, pr := range []string{"tcp", "udp"} {
		if ps := b.Ports[pr]; !ps.Empty() {
			ev = append(ev, model.Evidence{Kind: "count", Detail: fmt.Sprintf("%s: %d port (%s)", pr, ps.Count(), shortRanges(ps)),
				Data: map[string]any{"proto": pr, "count": ps.Count(), "ranges": shortRanges(ps), "over": contains(over, pr)}})
		}
	}
	role := "contributes_ports"
	for _, v := range b.Views {
		ref := v.ruleRef()
		ev = append(ev, model.Evidence{Kind: "related_rule", Role: &role, Rule: &ref, Detail: "rule góp port cho khối"})
	}
	return append(ev, childEvidence(b, all)...)
}

// childEvidence liệt kê khối con (nằm trong b) có port mà b không có.
func childEvidence(b sourceBlock, all []sourceBlock) []model.Evidence {
	var ev []model.Evidence
	for _, c := range all {
		if c.Prefix == b.Prefix || c.Prefix.Bits() < b.Prefix.Bits() || !b.Prefix.Contains(c.Prefix.Addr()) {
			continue
		}
		for _, pr := range []string{"tcp", "udp"} {
			if extra := c.Ports[pr].Subtract(b.Ports[pr]); !extra.Empty() {
				ev = append(ev, model.Evidence{Kind: "note", Detail: fmt.Sprintf("khối con %s có thêm %d port %s riêng (%s)", c.Prefix, extra.Count(), pr, shortRanges(extra))})
			}
		}
	}
	return ev
}

// contains cho biết danh sách chứa chuỗi.
func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// shortRanges viết tập port thành dải rút gọn, ví dụ "22,80,1000-2000".
func shortRanges(ps netset.PortSet) string { return portsLabel(ps.Ranges()) }
