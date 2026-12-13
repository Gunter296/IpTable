package main

import (
	"itablev2/engine/internal/model"
	. "itablev2/engine/internal/policy/rrtest"
)

// exServer là IP server của nhóm phơi lộ.
const exServer = "198.51.100.10"

// str trả con trỏ chuỗi.
func str(s string) *string { return &s }

// exFixtures liệt kê các ca nhóm phơi lộ (spec exposure mục 11, địa chỉ mẫu thay bằng TEST-NET).
func exFixtures() []fixture {
	fx := func(name string, chains []ChainSpec, opts ...CtxOpt) fixture {
		return fixture{name: name, server: exServer, chains: chains, opts: append([]CtxOpt{Status("ROUTES", "ok")}, opts...)}
	}
	tcp22 := func(o ...Opt) RuleSpec { return R("accept", append([]Opt{Proto("tcp"), Dport(22, 22)}, o...)...) }
	web := func(o ...Opt) RuleSpec { return R("accept", append([]Opt{Proto("tcp"), Dport(443, 443)}, o...)...) }
	rt := func(dst string) model.Route {
		return model.Route{Family: "ip", Table: "main", Dst: str(dst), Gateway: str("198.51.100.1")}
	}
	self := Interfaces(model.Interface{Name: "eth0", Addrs: []model.Addr{{Family: "ip", Cidr: exServer + "/24"}}})
	mysql := R("accept", Src("203.0.113.0/24"), Proto("tcp"), Dport(3306, 3306))
	return []fixture{
		fx("ex-01-pub-mgmt", []ChainSpec{inChain("drop", tcp22(Src("203.0.113.98/32")))}),
		fx("ex-02-any-mgmt-all-ports", []ChainSpec{inChain("drop", tcp22(), R("accept", Src("0.0.0.0/0")))}),
		fx("ex-02b-kube-chain-exempt", []ChainSpec{inChain("drop", R("jump", Target("KUBE-SERVICES"))),
			User("filter", "KUBE-SERVICES", R("accept", Src("10.0.0.0/8"), Proto("tcp"), Dport(80, 80)))}),
		fx("ex-03-fake-private-route-part", []ChainSpec{inChain("drop", mysql)}, Routes(rt("203.0.113.0/25"))),
		fx("ex-04-route-slash1-not-internal", []ChainSpec{inChain("drop", mysql)}, Routes(rt("128.0.0.0/1"))),
		fx("ex-05-negated-src", []ChainSpec{inChain("drop", tcp22(NotSrc("10.0.0.0/8")))}),
		fx("ex-06a-policy-routing-from", []ChainSpec{inChain("drop", mysql)}, self,
			IPRules(model.IPRule{Family: "ip", Priority: 100, Selector: str("from " + exServer), Table: str("100")}),
			Routes(model.Route{Family: "ip", Table: "100", Dst: str("203.0.113.0/25")})),
		fx("ex-06b-policy-routing-fwmark", []ChainSpec{inChain("drop", mysql)}, self,
			IPRules(model.IPRule{Family: "ip", Priority: 100, Selector: str("fwmark 0x1"), Table: str("100")}),
			Routes(model.Route{Family: "ip", Table: "100", Dst: str("203.0.113.0/25")})),
		fx("ex-07a-tunnel-medium", []ChainSpec{inChain("drop", web(InIf("wg0"), Src("10.8.0.5/32")))}),
		fx("ex-07b-tunnel-high", []ChainSpec{inChain("drop", tcp22(InIf("wg0")))}),
		fx("ex-08a-broad", []ChainSpec{inChain("drop", R("accept", Src("10.0.0.0/16"), Proto("tcp"), Dport(80, 80)))}),
		fx("ex-08b-broad-mgmt", []ChainSpec{inChain("drop", tcp22(Src("10.0.0.0/16")))}),
		fx("ex-09-pub-wide-and-svc", []ChainSpec{inChain("drop", web(Src("198.51.100.0/24")), web(Src("203.0.113.8/30")))}),
		fx("ex-10-bad-range", []ChainSpec{inChain("drop", R("accept", SrcRange("10.255.62.162-10.155.62.163")))}),
		fx("ex-11-shadowed-part", []ChainSpec{inChain("drop", R("drop", Src("203.0.113.0/25")), web(Src("203.0.113.0/24")))}),
		{name: "ex-12-inet-any-mgmt", server: exServer, nft: []ChainSpec{Inet(Base("filter", "input", "input", 0, "drop", tcp22()))},
			opts: []CtxOpt{Status("ROUTES", "ok")}},
	}
}
