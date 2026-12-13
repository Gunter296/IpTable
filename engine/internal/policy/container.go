package policy

import (
	"fmt"
	"path"
	"strings"

	"itablev2/engine/internal/model"
)

// containerPolicy là policy phơi lộ qua cổng publish: DOCKER-EXPOSED (kind docker) hoặc K8S-NODEPORT-EXPOSED (kind k8s).
type containerPolicy struct{ code, kind string }

// DockerExposed là policy DOCKER-EXPOSED.
func DockerExposed() Policy { return &containerPolicy{"DOCKER-EXPOSED", "docker"} }

// K8sNodePortExposed là policy K8S-NODEPORT-EXPOSED.
func K8sNodePortExposed() Policy { return &containerPolicy{"K8S-NODEPORT-EXPOSED", "k8s"} }

// Code trả mã policy.
func (p *containerPolicy) Code() string { return p.code }

// Required: chỉ cần ruleset runtime; điều kiện bảng nat và IPVS nằm ở SkipReason.
func (p *containerPolicy) Required() []string { return []string{SecRulesetIP} }

// OriginScope: mọi origin (rule DNAT do Docker/kube-proxy sinh).
func (p *containerPolicy) OriginScope() []string { return nil }

// DependsOnReach: kết quả phụ thuộc tập nguồn tới được (D-152).
func (p *containerPolicy) DependsOnReach(string) bool { return true }

// SkipReason: Docker bỏ qua khi có dấu hiệu Docker mà runtime không có bảng nat; K8s bỏ qua khi chạy IPVS.
func (p *containerPolicy) SkipReason(ctx *Context) []model.MissingSection {
	if p.kind == "k8s" {
		if ipvsMode(ctx) {
			return []model.MissingSection{{Code: "KUBE_PROXY_IPVS", Status: "not_available"}}
		}
		return nil
	}
	if !hasNatTable(ctx) && dockerEvidence(ctx) {
		return []model.MissingSection{{Code: SecRulesetIP + ":nat", Status: "absent"}}
	}
	return nil
}

// hasNatTable cho biết ruleset runtime có chain thuộc bảng nat.
func hasNatTable(ctx *Context) bool {
	for i := range ctx.In.Rulesets {
		for _, c := range ctx.In.Rulesets[i].Chains {
			if c.Table == "nat" {
				return true
			}
		}
	}
	return false
}

// dockerEvidence cho biết máy có dấu hiệu Docker (container publish, interface docker0 hoặc chain DOCKER).
func dockerEvidence(ctx *Context) bool {
	if len(ctx.In.Context.DockerPublish) > 0 {
		return true
	}
	for _, ifc := range ctx.In.Context.Interfaces {
		if ifc.Name == "docker0" {
			return true
		}
	}
	return anyChainPrefix(ctx, "ip", "DOCKER")
}

// ipvsMode cho biết kube-proxy chạy IPVS: có chain KUBE-IPVS-*, hoặc có process kube-proxy mà không có chain KUBE-SVC-*.
func ipvsMode(ctx *Context) bool {
	if anyChainPrefix(ctx, "ip", "KUBE-IPVS-") {
		return true
	}
	for _, pr := range ctx.In.Context.Processes {
		if path.Base(pr.Exe) == "kube-proxy" {
			return !anyChainPrefix(ctx, "ip", "KUBE-SVC-")
		}
	}
	return false
}

// Evaluate báo cạnh publish còn mở cho mọi nguồn; cạnh đã thu hẹp được chấm bởi các policy PUB-*/BROAD*.
func (p *containerPolicy) Evaluate(ctx *Context) []model.Finding {
	out := []model.Finding{}
	seen := map[string]bool{}
	for _, fam := range activeFamilies(ctx) {
		for _, pp := range PublishPaths(ctx, fam) {
			if pp.Kind != p.kind || !pp.Src.All {
				continue
			}
			f := p.finding(ctx, pp)
			if !seen[f.FindingKey] {
				seen[f.FindingKey] = true
				out = append(out, f)
			}
		}
	}
	return out
}

// finding dựng finding của một cạnh publish mở cho mọi nguồn.
func (p *containerPolicy) finding(ctx *Context, pp PublishPath) model.Finding {
	sev, conf := "high", "full"
	if pp.portProps(ctx).mgmt {
		sev = "critical"
	}
	if pp.Src.Partial || pp.CNIUnknown || (pp.Calico && pp.Kind == "k8s") {
		conf = "partial"
	}
	ev := pp.exposureEvidence(ctx)
	if pp.Calico && pp.Kind == "k8s" {
		ev = append(ev, model.Evidence{Kind: "note", Detail: "máy dùng Calico (chain cali-*): chưa mô phỏng policy của Calico"})
	}
	ev = append(ev, jumpEvidence(ctx, pp.Fam, pp.Visit)...)
	msg := fmt.Sprintf("Cổng publish %s/%s → %s mở cho mọi nguồn", portsLabel(pp.HostPorts()), pp.Proto, pp.target())
	if p.kind == "k8s" {
		msg = strings.Replace(msg, "Cổng publish", "NodePort", 1)
	}
	return pp.Finding(ctx, p.code, sev, conf, "", msg, dedupEvidence(ev))
}
