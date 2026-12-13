package policy

import (
	"fmt"
	"regexp"

	"itablev2/engine/internal/canon"
	"itablev2/engine/internal/model"
	"itablev2/engine/internal/netset"
)

// svcComment khớp comment dạng "namespace/service:port" của kube-proxy.
var svcComment = regexp.MustCompile(`^[a-z0-9.-]+/[A-Za-z0-9._-]+(:[A-Za-z0-9._-]+)?$`)

// ServiceOf trả "ns/svc:port" từ comment của rule hoặc lệnh jump trên đường đi, rỗng nếu không có.
func (p PublishPath) ServiceOf() string {
	for _, r := range pathRules(p.Visit) {
		if r.Comment != nil && svcComment.MatchString(*r.Comment) {
			return *r.Comment
		}
	}
	return ""
}

// HostPorts trả các dải port host của đường publish (hợp port của các hộp còn tới được).
func (p PublishPath) HostPorts() [][2]int {
	var rs [][2]int
	for _, b := range p.Reach.Reach {
		rs = append(rs, b.Ports.Ranges()...)
	}
	return netset.NewPortSet(rs).Ranges()
}

// portsLabel viết dải port thành chuỗi "80,8000-8100".
func portsLabel(rs [][2]int) string {
	out := ""
	for i, r := range rs {
		if i > 0 {
			out += ","
		}
		if r[0] == r[1] {
			out += itoa(r[0])
		} else {
			out += itoa(r[0]) + "-" + itoa(r[1])
		}
	}
	return out
}

// portProps tính thuộc tính port của đường publish: port host hoặc port container giao sensitive_ports là mgmt.
func (p PublishPath) portProps(ctx *Context) portProps {
	pp := portPropsOf(ctx, p.Reach)
	if netset.NewPortSet(ctx.Cfg.SensitiveRanges(p.Proto)).Contains(p.ContainerPort) {
		pp.mgmt = true
	}
	return pp
}

// target trả "ip:port" của container.
func (p PublishPath) target() string {
	return fmt.Sprintf("%s:%d", p.ContainerIP, p.ContainerPort)
}

// exposureEvidence dựng evidence mô tả cạnh publish (host:port → container) và ghi chú đường đi.
func (p PublishPath) exposureEvidence(ctx *Context) []model.Evidence {
	data := map[string]any{"host_ports": portsLabel(p.HostPorts()), "container_ip": p.ContainerIP.String(), "container_port": p.ContainerPort, "proto": p.Proto}
	if p.BindIP != "" {
		data["bind_ip"] = p.BindIP
	}
	ev := []model.Evidence{{Kind: "exposure", Detail: fmt.Sprintf("cạnh publish %s/%s → %s", portsLabel(p.HostPorts()), p.Proto, p.target()), Data: data}}
	if svc := p.ServiceOf(); svc != "" {
		ev = append(ev, model.Evidence{Kind: "service", Detail: svc})
	}
	if p.Kind == "docker" {
		ev = append(ev, dockerUserNote(ctx, p.Fam))
	}
	if p.CNIUnknown {
		ev = append(ev, model.Evidence{Kind: "note", Detail: "đường CNI không xác định"})
	}
	return ev
}

// dockerUserNote ghi chain DOCKER-USER có rule hay không.
func dockerUserNote(ctx *Context, fam string) model.Evidence {
	c := ctx.Walkers[fam].Chain("filter", "DOCKER-USER")
	if c == nil || len(c.Rules) == 0 {
		return model.Evidence{Kind: "note", Detail: "DOCKER-USER không có rule"}
	}
	return model.Evidence{Kind: "note", Detail: fmt.Sprintf("DOCKER-USER có %d rule", len(c.Rules))}
}

// Finding dựng finding scope rule của rule DNAT; subject_key thêm `|dst=<ip>:<port>` để mỗi container một finding (D-249).
func (p PublishPath) Finding(ctx *Context, code, sev, conf, part, msg string, ev []model.Evidence) model.Finding {
	f := ctx.RuleFinding(code, sev, conf, p.Visit.Chain, p.Visit.Rule, msg, ev)
	f.SubjectKey += "|dst=" + p.target()
	key := f.SubjectKey
	if multiPartCodes[code] && part != "" {
		key += "|part=" + part
	}
	f.FindingKey = canon.FindingKey(ctx.In.Server.IP, code, key)
	return f
}

// publishHits chấm tập nguồn đã thu hẹp của các đường publish và cộng vào aggs (mã PUB-*, BROAD*, FAKE-PRIVATE... trên cạnh publish).
func publishHits(ctx *Context, fam string, aggs map[string]*expAgg, order []string) []string {
	for _, p := range PublishPaths(ctx, fam) {
		p := p
		if p.Kind == "internal" || p.Src.Empty() || p.Src.All {
			continue
		}
		exempt := contextExempt(p.Visit, p.Src.Src)
		for _, h := range scoreClass(ctx, fam, p.Src, p.portProps(ctx), exempt) {
			if userOnlyCodes[h.code] && p.Visit.Rule.OriginTag != "user" {
				continue
			}
			key := ruleHitKey(p.Visit, h) + "|dst=" + p.target()
			a := aggs[key]
			if a == nil {
				a = &expAgg{rule: p.Visit.Rule, visit: p.Visit, hit: h, pub: &p}
				aggs[key], order = a, append(order, key)
			} else if sevRank(h.sev) > sevRank(a.hit.sev) {
				a.hit.sev = h.sev
			}
			a.partial = a.partial || p.Src.Partial || p.Calico && p.Kind == "k8s"
			a.evidence = append(a.evidence, append(hitEvidence(ctx, fam, p.Visit, h, p.Src), p.exposureEvidence(ctx)...)...)
		}
	}
	return order
}
