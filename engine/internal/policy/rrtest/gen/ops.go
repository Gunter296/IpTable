package main

import (
	. "itablev2/engine/internal/policy/rrtest"
)

// opsServer là IP server của nhóm vận hành.
const opsServer = "192.0.2.30"

// inChain dựng chain INPUT của bảng filter với policy.
func inChain(pol string, rules ...RuleSpec) ChainSpec {
	return Base("filter", "INPUT", "input", 0, pol, rules...)
}

// opsFixtures liệt kê 12 ca nhóm vận hành (spec ops mục 11).
func opsFixtures() []fixture {
	web, tls := func() RuleSpec { return R("accept", Proto("tcp"), Dport(80, 80)) }, func() RuleSpec { return R("accept", Proto("tcp"), Dport(443, 443)) }
	allow10 := func(o ...Opt) RuleSpec { return R("accept", append([]Opt{Src("10.0.0.0/8")}, o...)...) }
	deny101 := func(o ...Opt) RuleSpec { return R("drop", append([]Opt{Src("10.1.0.0/16")}, o...)...) }
	pub := R("accept", Src("203.0.113.0/24"), Proto("tcp"), Dport(22, 22))
	pub6 := R("accept", Src("2001:db8:1::/48"), Proto("tcp"), Dport(22, 22))
	fx := func(name string, chains []ChainSpec, opts ...CtxOpt) fixture {
		return fixture{name: name, server: opsServer, chains: chains, opts: append([]CtxOpt{Status("ROUTES", "ok")}, opts...)}
	}
	dock := User("filter", "DOCKER", R("accept", Proto("tcp"), Dport(8080, 8080), Origin("docker")))
	dock.OriginTag = "docker"
	return []fixture{
		fx("ops-01-rule-added", []ChainSpec{inChain("drop", web(), tls())}, Persistent("ok", inChain("drop", web()))),
		fx("ops-02-policy-looser-medium", []ChainSpec{inChain("drop", web())}, Persistent("ok", inChain("accept", web()))),
		fx("ops-03-policy-tighter-low", []ChainSpec{inChain("accept", web())}, Persistent("ok", inChain("drop", web()))),
		fx("ops-04-harmless-swap", []ChainSpec{inChain("drop", tls(), web())}, Persistent("ok", inChain("drop", web(), tls()))),
		fx("ops-05-meaningful-swap", []ChainSpec{inChain("drop", deny101(), allow10())}, Persistent("ok", inChain("drop", allow10(), deny101()))),
		fx("ops-06-over-approx-swap", []ChainSpec{inChain("drop", deny101(), allow10(OverApprox()))}, Persistent("ok", inChain("drop", allow10(OverApprox()), deny101()))),
		fx("ops-07-persistent-not-available", []ChainSpec{inChain("drop", web())}, Status("PERSISTENT_IPTABLES", "not_available")),
		fx("ops-08-persistent-empty", []ChainSpec{inChain("drop", web())}, Persistent("empty")),
		fx("ops-09-docker-chain-ignored", []ChainSpec{inChain("drop", web()), dock}, Persistent("ok", inChain("drop", web()))),
		{name: "ops-10-raw-incomplete", server: opsServer, chains: []ChainSpec{inChain("accept", pub), Base("raw", "PREROUTING", "prerouting", -300, "accept")},
			ip6:  []ChainSpec{Base("filter", "INPUT", "input", 0, "accept", pub6)},
			opts: []CtxOpt{Status("ROUTES", "ok"), Capture("ip", "raw", 3, 2)}},
		{name: "ops-11-filter-incomplete", server: opsServer, chains: []ChainSpec{inChain("accept", pub)},
			opts: []CtxOpt{Status("ROUTES", "ok"), Capture("ip", "filter", 5, 4)}},
		{name: "ops-12-inet-incomplete-ip", server: opsServer, nft: []ChainSpec{Inet(Base("filter", "input", "input", 0, "accept"))},
			opts: []CtxOpt{Status("ROUTES", "ok"), Capture("ip", "filter", 5, 4)}},
	}
}
