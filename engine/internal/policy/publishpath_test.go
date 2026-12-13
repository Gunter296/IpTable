package policy

import (
	"testing"

	"itablev2/engine/internal/model"
)

// natBase dựng base chain prerouting của bảng nat (priority -100) hoặc raw (-300).
func preChain(table string, prio int, rules ...model.Rule) model.Chain {
	c := baseChain("ip", table, "PREROUTING", "prerouting", "accept", rules...)
	c.Priority = &prio
	return c
}

// dnat dựng rule DNAT host:port -> to.
func dnat(to string, hostPort int, extra ...ropt) model.Rule {
	opts := append([]ropt{target("DNAT"), proto("tcp"), dport(hostPort, hostPort), func(r *model.Rule) {
		r.Verdict.Options = map[string]any{"to-destination": to}
	}}, extra...)
	return rule(1, "nat", opts...)
}

// fwdChain dựng chain FORWARD của bảng filter với policy.
func fwdChain(pol string, rules ...model.Rule) model.Chain {
	return baseChain("ip", "filter", "FORWARD", "forward", pol, rules...)
}

// dockerRules là cụm FORWARD của Docker: DOCKER-USER, jump DOCKER theo -o docker0 và rule ACCEPT của container.
func dockerFilter(pol string, user ...model.Rule) []model.Chain {
	jDocker := rule(2, "jump", target("DOCKER"), outIf("docker0"))
	jUser := rule(1, "jump", target("DOCKER-USER"))
	acc := rule(1, "accept", dst("172.17.0.2/32"), outIf("docker0"), inIfNeg("docker0"), proto("tcp"), dport(80, 80))
	return []model.Chain{fwdChain(pol, jUser, jDocker), userChain("ip", "filter", "DOCKER-USER", user...), userChain("ip", "filter", "DOCKER", acc)}
}

// paths trả các đường publish của family ip.
func pathsOf(t *testing.T, chains ...model.Chain) []PublishPath {
	t.Helper()
	return PublishPaths(newCtx(t, model.Context{}, chains...), "ip")
}

func natOnly(rules ...model.Rule) model.Chain { return preChain("nat", -100, rules...) }

func TestPublishPath_NoFilterAll(t *testing.T) {
	ps := pathsOf(t, natOnly(dnat("172.17.0.2:80", 8080)), fwdChain("accept"))
	if len(ps) != 1 || !ps[0].Src.All || ps[0].Narrowed || ps[0].CNIUnknown {
		t.Fatalf("%+v", ps)
	}
}

func TestPublishPath_DockerUserDropBlacklistNarrows(t *testing.T) {
	ch := append(dockerFilter("drop", rule(1, "drop", src("1.2.3.4/32"))), natOnly(dnat("172.17.0.2:80", 8080)))
	ps := pathsOf(t, ch...)
	if len(ps) != 1 || !ps[0].Narrowed || ps[0].Src.All || ps[0].Src.Src.Contains(mustAddr("1.2.3.4")) || !ps[0].Src.Src.Contains(mustAddr("8.8.8.8")) {
		t.Fatalf("%+v", ps)
	}
}

func TestPublishPath_WhitelistReturnThenDrop(t *testing.T) {
	ch := append(dockerFilter("drop", rule(1, "return", src("10.0.0.0/8")), rule(2, "drop")), natOnly(dnat("172.17.0.2:80", 8080)))
	ps := pathsOf(t, ch...)
	if len(ps) != 1 || !ps[0].Narrowed || ps[0].Src.Src.Contains(mustAddr("8.8.8.8")) || !ps[0].Src.Src.Contains(mustAddr("10.1.1.1")) {
		t.Fatalf("%+v", ps)
	}
}

func TestPublishPath_DropPort80Only(t *testing.T) {
	// DROP port 80 của container không áp cho dịch vụ port 443.
	ch := []model.Chain{natOnly(dnat("172.17.0.3:443", 443)), fwdChain("accept", rule(1, "drop", proto("tcp"), dport(80, 80)))}
	ps := pathsOf(t, ch...)
	if len(ps) != 1 || !ps[0].Src.All {
		t.Fatalf("%+v", ps)
	}
	ch = []model.Chain{natOnly(dnat("172.17.0.3:80", 80)), fwdChain("accept", rule(1, "drop", proto("tcp"), dport(80, 80)))}
	if ps = pathsOf(t, ch...); len(ps) != 1 || !ps[0].Src.Empty() {
		t.Fatalf("port 80 phải rỗng: %+v", ps)
	}
}

func TestPublishPath_RawPreroutingDropEmpties(t *testing.T) {
	raw := preChain("raw", -300, rule(1, "drop", proto("tcp"), dport(8080, 8080)))
	ps := pathsOf(t, raw, natOnly(dnat("172.17.0.2:80", 8080)), fwdChain("accept"))
	if len(ps) != 1 || !ps[0].Src.Empty() {
		t.Fatalf("%+v", ps)
	}
}

func TestPublishPath_ForwardPolicyDropNoAccept(t *testing.T) {
	ps := pathsOf(t, natOnly(dnat("172.17.0.2:80", 8080)), fwdChain("drop"))
	if len(ps) != 1 || !ps[0].Src.Empty() || ps[0].CNIUnknown {
		t.Fatalf("%+v", ps)
	}
}

func TestPublishPath_Docker28ForwardChain(t *testing.T) {
	// Docker 28 gọi chain DOCKER-FORWARD; không cố định tên chain.
	acc := rule(1, "accept", dst("172.17.0.2/32"), outIf("docker0"), proto("tcp"), dport(80, 80))
	ch := []model.Chain{natOnly(dnat("172.17.0.2:80", 8080)),
		fwdChain("drop", rule(1, "jump", target("DOCKER-FORWARD"))),
		userChain("ip", "filter", "DOCKER-FORWARD", rule(1, "jump", target("DOCKER-USER")), rule(2, "jump", target("DOCKER"), outIf("docker0"))),
		userChain("ip", "filter", "DOCKER-USER", rule(1, "drop", src("1.2.3.4/32"))),
		userChain("ip", "filter", "DOCKER", acc)}
	ps := pathsOf(t, ch...)
	if len(ps) != 1 || !ps[0].Narrowed || ps[0].Src.Src.Contains(mustAddr("1.2.3.4")) || !ps[0].Src.Src.Contains(mustAddr("9.9.9.9")) {
		t.Fatalf("%+v", ps)
	}
}

func TestPublishPath_PodSameNodeCNIUnknown(t *testing.T) {
	cni := "cni0"
	ctx := model.Context{Interfaces: []model.Interface{{Name: cni, Addrs: []model.Addr{{Family: "ip", Cidr: "10.88.0.1/16"}}}}}
	c := newCtx(t, ctx, natOnly(dnat("10.88.0.5:80", 30080)), fwdChain("drop"))
	ps := PublishPaths(c, "ip")
	if len(ps) != 1 || !ps[0].CNIUnknown || !ps[0].Src.All {
		t.Fatalf("%+v", ps)
	}
	ps = pathsOf(t, natOnly(dnat("10.88.0.5:80", 30080)))
	if len(ps) != 1 || !ps[0].CNIUnknown {
		t.Fatalf("không có FORWARD filter phải CNIUnknown: %+v", ps)
	}
}

func TestPublishPath_LoopbackBindNoEdge(t *testing.T) {
	ps := pathsOf(t, natOnly(dnat("172.17.0.2:80", 8080, dst("127.0.0.1/32"))), fwdChain("accept"))
	if len(ps) != 0 {
		t.Fatalf("%+v", ps)
	}
	ps = pathsOf(t, natOnly(dnat("172.17.0.2:80", 8080, dst("192.0.2.5/32"))), fwdChain("accept"))
	if len(ps) != 1 || ps[0].BindIP != "192.0.2.5" {
		t.Fatalf("%+v", ps)
	}
}

func TestPublishPath_IPv6Dnat(t *testing.T) {
	nat := baseChain("ip6", "nat", "PREROUTING", "prerouting", "accept", dnat("[fd00::2]:80", 8080))
	fw := baseChain("ip6", "filter", "FORWARD", "forward", "accept")
	ps := PublishPaths(newCtx(t, model.Context{}, nat, fw), "ip6")
	if len(ps) != 1 || !ps[0].Src.All || ps[0].ContainerPort != 80 {
		t.Fatalf("%+v", ps)
	}
}

func TestPublishPath_CaliFlag(t *testing.T) {
	ps := pathsOf(t, natOnly(dnat("172.17.0.2:80", 8080)), fwdChain("accept", rule(1, "jump", target("cali-FORWARD"))), userChain("ip", "filter", "cali-FORWARD"))
	if len(ps) != 1 || !ps[0].Calico {
		t.Fatalf("%+v", ps)
	}
}
