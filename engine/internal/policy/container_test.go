package policy

import (
	"strings"
	"testing"

	"itablev2/engine/internal/model"
)

// dockerCtx dựng ngữ cảnh Docker: DNAT host:port -> 172.17.0.2:cport, FORWARD policy drop + DOCKER chain, DOCKER-USER tuỳ chọn.
func dockerCtx(t *testing.T, hostPort, cport int, user ...model.Rule) *Context {
	t.Helper()
	acc := rule(1, "accept", dst("172.17.0.2/32"), outIf("docker0"), inIfNeg("docker0"), proto("tcp"), dport(cport, cport))
	d := dnat("172.17.0.2:"+itoa(cport), hostPort)
	d.Position = 1
	ch := []model.Chain{natOnly(d),
		fwdChain("drop", rule(1, "jump", target("DOCKER-USER")), rule(2, "jump", target("DOCKER"), outIf("docker0"))),
		userChain("ip", "filter", "DOCKER-USER", user...), userChain("ip", "filter", "DOCKER", acc)}
	return newCtx(t, model.Context{}, ch...)
}

// exposed chạy một policy container.
func exposed(p Policy, ctx *Context) []model.Finding { return p.Evaluate(ctx) }

// hasCode cho biết exposureOf có finding của mã.
func hasCode(ctx *Context, code string) []model.Finding { return exposureOf(ctx).byCode[code] }

func TestDocker_NoFilterHigh(t *testing.T) {
	f := mustOne(t, exposed(DockerExposed(), dockerCtx(t, 8080, 80)))
	if f.Severity != "high" || f.Confidence != "full" || f.PolicyCode != "DOCKER-EXPOSED" || !strings.Contains(f.SubjectKey, "|dst=172.17.0.2:80") {
		t.Fatalf("%+v", f)
	}
}

func TestDocker_Port3306Critical(t *testing.T) {
	f := mustOne(t, exposed(DockerExposed(), dockerCtx(t, 13306, 3306)))
	if f.Severity != "critical" {
		t.Fatalf("%+v", f)
	}
	f = mustOne(t, exposed(DockerExposed(), dockerCtx(t, 22, 8080)))
	if f.Severity != "critical" {
		t.Fatalf("port host nhạy cảm: %+v", f)
	}
}

func TestDocker_BlacklistNotExposed_PubScored(t *testing.T) {
	ctx := dockerCtx(t, 8080, 80, rule(1, "drop", src("1.2.3.4/32")))
	if fs := exposed(DockerExposed(), ctx); len(fs) != 0 {
		t.Fatalf("danh sách đen không được báo DOCKER-EXPOSED: %+v", fs)
	}
	if len(hasCode(ctx, "PUB-WIDE")) != 1 {
		t.Fatalf("PUB-WIDE phải chấm trên cạnh publish: %+v", exposureOf(ctx).byCode)
	}
}

func TestDocker_WhitelistBroadMedium(t *testing.T) {
	// Danh sách trắng /29 public (hẹp): PUB-SVC medium; /24 (rộng): PUB-WIDE high.
	ctx := dockerCtx(t, 8080, 80, rule(1, "return", src("203.0.113.8/29")), rule(2, "drop"))
	if len(exposed(DockerExposed(), ctx)) != 0 {
		t.Fatal("không báo DOCKER-EXPOSED")
	}
	fs := hasCode(ctx, "PUB-SVC")
	if len(fs) != 1 || fs[0].Severity != "medium" {
		t.Fatalf("%+v", exposureOf(ctx).byCode)
	}
	ctx = dockerCtx(t, 8080, 80, rule(1, "return", src("203.0.113.0/24")), rule(2, "drop"))
	if fs := hasCode(ctx, "PUB-WIDE"); len(fs) != 1 || fs[0].Severity != "high" {
		t.Fatalf("%+v", exposureOf(ctx).byCode)
	}
}

func TestDocker_Port80Dropped443Exposed(t *testing.T) {
	user := rule(1, "drop", proto("tcp"), dport(80, 80))
	if fs := exposed(DockerExposed(), dockerCtx(t, 8080, 80, user)); len(fs) != 0 {
		t.Fatalf("port 80 bị DROP: %+v", fs)
	}
	mustOne(t, exposed(DockerExposed(), dockerCtx(t, 8443, 443, user)))
}

func TestDocker_LoopbackBindNone(t *testing.T) {
	d := dnat("172.17.0.2:80", 8080, dst("127.0.0.1/32"))
	ctx := newCtx(t, model.Context{}, natOnly(d), fwdChain("accept"))
	if len(exposed(DockerExposed(), ctx)) != 0 {
		t.Fatal("bind loopback không báo")
	}
}

func TestDocker_Docker28SameAsClassic(t *testing.T) {
	acc := rule(1, "accept", dst("172.17.0.2/32"), outIf("docker0"), proto("tcp"), dport(80, 80))
	ch := []model.Chain{natOnly(dnat("172.17.0.2:80", 8080)), fwdChain("drop", rule(1, "jump", target("DOCKER-FORWARD"))),
		userChain("ip", "filter", "DOCKER-FORWARD", rule(1, "jump", target("DOCKER"), outIf("docker0"))), userChain("ip", "filter", "DOCKER", acc)}
	mustOne(t, exposed(DockerExposed(), newCtx(t, model.Context{}, ch...)))
}

func TestDocker_MissingNatSkipped(t *testing.T) {
	name := "web"
	ctx := newCtx(t, model.Context{DockerPublish: []model.DockerPublish{{ContainerName: &name}}}, fwdChain("accept"))
	if got := DockerExposed().(Skipper).SkipReason(ctx); len(got) != 1 || got[0].Status != "absent" {
		t.Fatalf("%+v", got)
	}
	ctx = newCtx(t, model.Context{}, fwdChain("accept"))
	if got := DockerExposed().(Skipper).SkipReason(ctx); len(got) != 0 {
		t.Fatalf("không có dấu hiệu Docker thì không skip: %+v", got)
	}
}

// k8sCtx dựng chuỗi kube-proxy NodePort: PREROUTING → KUBE-SERVICES → KUBE-NODEPORTS → KUBE-EXT → KUBE-SVC → KUBE-SEP (DNAT).
func k8sCtx(t *testing.T, nodePort int, ep string, extra ...model.Chain) *Context {
	t.Helper()
	cm := "default/web:http"
	np := rule(1, "jump", target("KUBE-EXT-AAA"), proto("tcp"), dport(nodePort, nodePort), func(r *model.Rule) { r.Comment = &cm })
	d := dnat(ep, nodePort)
	d.Match.Dport = nil
	ch := []model.Chain{natOnly(rule(1, "jump", target("KUBE-SERVICES"))),
		userChain("ip", "nat", "KUBE-SERVICES", rule(1, "jump", target("KUBE-NODEPORTS"))),
		userChain("ip", "nat", "KUBE-NODEPORTS", np),
		userChain("ip", "nat", "KUBE-EXT-AAA", rule(1, "jump", target("KUBE-SVC-AAA"))),
		userChain("ip", "nat", "KUBE-SVC-AAA", rule(1, "jump", target("KUBE-SEP-AAA"))),
		userChain("ip", "nat", "KUBE-SEP-AAA", d), fwdChain("accept")}
	return newCtx(t, model.Context{}, append(ch, extra...)...)
}

func TestK8s_NodePortHigh(t *testing.T) {
	f := mustOne(t, exposed(K8sNodePortExposed(), k8sCtx(t, 30080, "10.244.1.5:8080")))
	if f.Severity != "high" || f.Confidence != "full" {
		t.Fatalf("%+v", f)
	}
	var svc bool
	for _, e := range f.Evidence {
		svc = svc || (e.Kind == "service" && e.Detail == "default/web:http")
	}
	if !svc {
		t.Fatalf("thiếu evidence service: %+v", f.Evidence)
	}
}

func TestK8s_Port6443Critical(t *testing.T) {
	ctx := k8sCtx(t, 30080, "10.244.1.5:3306")
	if f := mustOne(t, exposed(K8sNodePortExposed(), ctx)); f.Severity != "critical" {
		t.Fatalf("%+v", f)
	}
}

func TestK8s_LoadBalancerSourceRangesBroad(t *testing.T) {
	// KUBE-FW-X chỉ cho 203.0.113.0/24 rồi KUBE-EXT; còn lại MARK-DROP.
	cm := "default/lb:http"
	fw := userChain("ip", "nat", "KUBE-FW-LB", rule(1, "jump", target("KUBE-EXT-LB"), src("203.0.113.0/24")), rule(2, "jump", target("KUBE-MARK-DROP")))
	ch := []model.Chain{natOnly(rule(1, "jump", target("KUBE-SERVICES"))),
		userChain("ip", "nat", "KUBE-SERVICES", rule(1, "jump", target("KUBE-FW-LB"), dst("192.0.2.80/32"), proto("tcp"), dport(80, 80), func(r *model.Rule) { r.Comment = &cm })),
		fw, userChain("ip", "nat", "KUBE-EXT-LB", rule(1, "jump", target("KUBE-SEP-LB"))),
		userChain("ip", "nat", "KUBE-SEP-LB", func() model.Rule { d := dnat("10.244.1.9:8080", 80); d.Match.Dport = nil; return d }()), fwdChain("accept")}
	ctx := newCtx(t, model.Context{}, ch...)
	if len(exposed(K8sNodePortExposed(), ctx)) != 0 {
		t.Fatal("LoadBalancerSourceRanges thu hẹp: không báo K8S-NODEPORT-EXPOSED")
	}
	if len(hasCode(ctx, "PUB-SVC"))+len(hasCode(ctx, "PUB-WIDE")) != 1 {
		t.Fatalf("%+v", exposureOf(ctx).byCode)
	}
}

func TestK8s_AdminRawDropNone(t *testing.T) {
	raw := preChain("raw", -300, rule(1, "drop", proto("tcp"), dport(30080, 30080)))
	ctx := k8sCtx(t, 30080, "10.244.1.5:8080", raw)
	if fs := exposed(K8sNodePortExposed(), ctx); len(fs) != 0 {
		t.Fatalf("%+v", fs)
	}
}

func TestK8s_CaliPartial(t *testing.T) {
	ctx := k8sCtx(t, 30080, "10.244.1.5:8080", userChain("ip", "filter", "cali-FORWARD"))
	if f := mustOne(t, exposed(K8sNodePortExposed(), ctx)); f.Confidence != "partial" {
		t.Fatalf("%+v", f)
	}
}

func TestK8s_IPVSSkipped(t *testing.T) {
	ctx := k8sCtx(t, 30080, "10.244.1.5:8080", userChain("ip", "nat", "KUBE-IPVS-FILTER"))
	if got := K8sNodePortExposed().(Skipper).SkipReason(ctx); len(got) != 1 {
		t.Fatalf("%+v", got)
	}
	ctx = newCtx(t, model.Context{Processes: []model.Process{{Exe: "/usr/local/bin/kube-proxy"}}}, fwdChain("accept"))
	if got := K8sNodePortExposed().(Skipper).SkipReason(ctx); len(got) != 1 {
		t.Fatalf("process kube-proxy không có KUBE-SVC: %+v", got)
	}
	if got := K8sNodePortExposed().(Skipper).SkipReason(k8sCtx(t, 30080, "10.244.1.5:8080")); len(got) != 0 {
		t.Fatalf("iptables mode không skip: %+v", got)
	}
}

func TestK8s_PodSameNodePartial(t *testing.T) {
	cni := "cni0"
	ctx := k8sCtx(t, 30080, "10.88.0.5:8080")
	ctx.In.Context.Interfaces = []model.Interface{{Name: cni, Addrs: []model.Addr{{Family: "ip", Cidr: "10.88.0.1/16"}}}}
	ctx.pub = nil
	f := mustOne(t, exposed(K8sNodePortExposed(), ctx))
	if f.Confidence != "partial" {
		t.Fatalf("%+v", f)
	}
}

func TestContainer_PubNotExemptInKubeChain(t *testing.T) {
	ctx := k8sCtx(t, 30080, "10.244.1.5:8080", preChain("raw", -300, rule(1, "drop", src("1.2.3.4/32"))))
	if len(hasCode(ctx, "PUB-WIDE")) != 1 {
		t.Fatalf("PUB-* không được miễn trong chain KUBE: %+v", exposureOf(ctx).byCode)
	}
}

func TestContainer_ReachAware(t *testing.T) {
	for _, p := range []Policy{DockerExposed(), K8sNodePortExposed()} {
		ra, ok := p.(ReachAware)
		if !ok || !ra.DependsOnReach("rule") {
			t.Fatalf("%s phải ReachAware", p.Code())
		}
	}
}
