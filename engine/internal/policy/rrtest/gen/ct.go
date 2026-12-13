package main

import (
	"fmt"

	"itablev2/engine/internal/model"
	. "itablev2/engine/internal/policy/rrtest"
)

// ctServer là IP server của nhóm container.
const ctServer = "198.51.100.20"

// ctDocker dựng bộ chain Docker cổ điển: nat PREROUTING→DOCKER (DNAT host:hostPort→ip:cport), filter FORWARD
// (DOCKER-USER, jump DOCKER theo -o docker0), chain DOCKER ACCEPT container; user là rule của DOCKER-USER.
func ctDocker(hostPort int, ip string, cport int, user ...RuleSpec) []ChainSpec {
	d := Origin("docker")
	to := fmt.Sprintf("%s:%d", ip, cport)
	return []ChainSpec{
		Base("nat", "PREROUTING", "prerouting", -100, "accept", R("jump", Target("DOCKER"), d)),
		User("nat", "DOCKER", R("nat", Target("DNAT"), Proto("tcp"), Dport(hostPort, hostPort), ToDest(to), NotInIf("docker0"), d)),
		Base("filter", "FORWARD", "forward", 0, "drop", R("jump", Target("DOCKER-USER")), R("jump", Target("DOCKER"), OutIf("docker0"), d)),
		User("filter", "DOCKER-USER", user...),
		User("filter", "DOCKER", R("accept", Dst(ip+"/32"), OutIf("docker0"), NotInIf("docker0"), Proto("tcp"), Dport(cport, cport), d)),
	}
}

// ctK8s dựng chuỗi kube-proxy NodePort tới endpoint ep (ip:port): PREROUTING→KUBE-SERVICES→KUBE-NODEPORTS→KUBE-EXT→KUBE-SVC→KUBE-SEP (DNAT).
func ctK8s(nodePort int, ep string) []ChainSpec {
	k := Origin("k8s")
	return []ChainSpec{
		Base("nat", "PREROUTING", "prerouting", -100, "accept", R("jump", Target("KUBE-SERVICES"), k)),
		User("nat", "KUBE-SERVICES", R("jump", Target("KUBE-NODEPORTS"), k)),
		User("nat", "KUBE-NODEPORTS", R("jump", Target("KUBE-EXT-AAAA"), Proto("tcp"), Dport(nodePort, nodePort), Comment("default/web:http"), k)),
		User("nat", "KUBE-EXT-AAAA", R("jump", Target("KUBE-SVC-AAAA"), k)),
		User("nat", "KUBE-SVC-AAAA", R("jump", Target("KUBE-SEP-AAAA"), k)),
		User("nat", "KUBE-SEP-AAAA", R("nat", Target("DNAT"), Proto("tcp"), ToDest(ep), k)),
		Base("filter", "FORWARD", "forward", 0, "accept"),
	}
}

// pub là một dòng docker_publish.
func pub(name string, hostPort int, ip string, cport int) CtxOpt {
	proto, hip := "tcp", "0.0.0.0"
	return Publish(model.DockerPublish{ContainerName: str(name), HostIP: &hip, HostPort: &hostPort, Proto: &proto, ContainerIP: &ip, ContainerPort: &cport})
}

// ctFixtures liệt kê các ca nhóm container (spec container mục 11; địa chỉ mẫu TEST-NET, container 172.17.0.x / 10.88.0.x).
func ctFixtures() []fixture {
	fx := func(name string, chains []ChainSpec, opts ...CtxOpt) fixture {
		return fixture{name: name, server: ctServer, chains: chains, opts: append([]CtxOpt{Status("ROUTES", "ok")}, opts...)}
	}
	web := pub("web", 9000, "172.17.0.2", 80)
	return []fixture{
		fx("ct-01-docker-open", ctDocker(9000, "172.17.0.2", 80), web),
		fx("ct-02-docker-user-blacklist", ctDocker(9000, "172.17.0.2", 80, R("drop", Src("203.0.113.99/32"))), web),
		fx("ct-03-docker-whitelist-narrow", ctDocker(9000, "172.17.0.2", 80, R("return", Src("203.0.113.8/29")), R("drop")), web),
		fx("ct-04-docker-mysql-critical", ctDocker(13306, "172.17.0.3", 3306), pub("db", 13306, "172.17.0.3", 3306)),
		fx("ct-05-docker-port-dropped", ctDocker(9000, "172.17.0.2", 80, R("drop", Proto("tcp"), Dport(80, 80))), web),
		fx("ct-06-docker-loopback-bind", loopbackBind(), web),
		fx("ct-07-docker28-forward-chain", docker28(), web),
		fx("ct-08-raw-drop-empties", append(ctDocker(9000, "172.17.0.2", 80),
			Base("raw", "PREROUTING", "prerouting", -300, "accept", R("drop", Proto("tcp"), Dport(9000, 9000)))), web),
		fx("ct-09-k8s-nodeport", ctK8s(30080, "10.244.1.5:9090")),
		fx("ct-10-k8s-lb-source-ranges", k8sSourceRanges()),
		fx("ct-11-k8s-ipvs-skipped", append(ctK8s(30080, "10.244.1.5:9090"), User("nat", "KUBE-IPVS-FILTER")), Processes("/usr/local/bin/kube-proxy")),
		fx("ct-12-k8s-calico-partial", append(ctK8s(30080, "10.244.1.5:9090"), User("filter", "cali-FORWARD"))),
	}
}

// loopbackBind là Docker publish bind 127.0.0.1 (rule DNAT chỉ áp cho -d 127.0.0.1).
func loopbackBind() []ChainSpec {
	cs := ctDocker(9000, "172.17.0.2", 80)
	cs[1] = User("nat", "DOCKER", R("nat", Target("DNAT"), Dst("127.0.0.1/32"), Proto("tcp"), Dport(9000, 9000), ToDest("172.17.0.2:80"), Origin("docker")))
	return cs
}

// docker28 là Docker 28: FORWARD nhảy DOCKER-FORWARD rồi mới tới DOCKER-USER và DOCKER.
func docker28() []ChainSpec {
	d := Origin("docker")
	cs := ctDocker(9000, "172.17.0.2", 80)
	cs[2] = Base("filter", "FORWARD", "forward", 0, "drop", R("jump", Target("DOCKER-FORWARD"), d))
	return append(cs, User("filter", "DOCKER-FORWARD", R("jump", Target("DOCKER-USER"), d), R("jump", Target("DOCKER"), OutIf("docker0"), d)))
}

// k8sSourceRanges là dịch vụ LoadBalancer có loadBalancerSourceRanges: KUBE-FW chỉ cho 203.0.113.0/24 rồi MARK-DROP.
func k8sSourceRanges() []ChainSpec {
	k := Origin("k8s")
	return []ChainSpec{
		Base("nat", "PREROUTING", "prerouting", -100, "accept", R("jump", Target("KUBE-SERVICES"), k)),
		User("nat", "KUBE-SERVICES", R("jump", Target("KUBE-FW-BBBB"), Dst("192.0.2.80/32"), Proto("tcp"), Dport(80, 80), Comment("default/lb:http"), k)),
		User("nat", "KUBE-FW-BBBB", R("jump", Target("KUBE-EXT-BBBB"), Src("203.0.113.0/24"), k), R("jump", Target("KUBE-MARK-DROP"), k)),
		User("nat", "KUBE-EXT-BBBB", R("jump", Target("KUBE-SEP-BBBB"), k)),
		User("nat", "KUBE-SEP-BBBB", R("nat", Target("DNAT"), Proto("tcp"), ToDest("10.244.1.9:9090"), k)),
		Base("filter", "FORWARD", "forward", 0, "accept"),
	}
}
