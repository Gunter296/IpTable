package main

import (
	"itablev2/engine/internal/model"
	. "itablev2/engine/internal/policy/rrtest"
)

// chServer là IP server của nhóm chain-host (mỗi nhóm một IP riêng để golden không đụng nhau).
const chServer = "192.0.2.20"

// fwdChain dựng chain FORWARD của bảng filter.
func fwdChain(pol string, rules ...RuleSpec) ChainSpec {
	return Base("filter", "FORWARD", "forward", 0, pol, rules...)
}

// ip6Opts dựng context ip6: section ip6/listen/interface ok, socket nghe [::]:111 và một địa chỉ IPv6.
func ip6Opts(scope, cidr string, extra ...CtxOpt) []CtxOpt {
	fam := "ip6"
	exe := "/usr/sbin/rpcbind"
	opts := []CtxOpt{Status("LISTENING_SOCKETS", "ok"), Status("NET_INTERFACES", "ok"),
		Listens(model.Listen{Proto: "tcp", Family: &fam, BindAddr: "::", Port: 111, Exe: &exe}),
		Interfaces(model.Interface{Name: "eth0", Addrs: []model.Addr{{Family: "ip6", Cidr: cidr, Scope: &scope}}})}
	return append(opts, extra...)
}

// chFixtures liệt kê các ca nhóm chain-host (spec chain-host mục 11).
func chFixtures() []fixture {
	one, zero := 1, 0
	est := func() RuleSpec { return R("accept", State("ESTABLISHED", "RELATED")) }
	lat := func() RuleSpec { return R("accept", InIf("br0"), OutIf("br0")) }
	in6 := Base("filter", "INPUT", "input", 0, "accept")
	drop4 := Base("filter", "INPUT", "input", 0, "drop")
	fx := func(name string, chains []ChainSpec, opts ...CtxOpt) fixture {
		return fixture{name: name, server: chServer, chains: chains, opts: opts}
	}
	return []fixture{
		fx("ch-01-forward-policy-accept", []ChainSpec{fwdChain("accept")}, Sysctl(model.Sysctl{IPForward: &one})),
		fx("ch-01b-forward-off-low", []ChainSpec{fwdChain("accept")}, Sysctl(model.Sysctl{IPForward: &zero})),
		fx("ch-02-forward-k8s-low", []ChainSpec{fwdChain("accept")}, Sysctl(model.Sysctl{IPForward: &one}), Processes("/usr/bin/kubelet")),
		fx("ch-03-forward-rule-open", []ChainSpec{fwdChain("drop", R("accept", InIf("eth0"), OutIf("eth1")))}, Sysctl(model.Sysctl{IPForward: &one})),
		fx("ch-04-established-only", []ChainSpec{fwdChain("drop", est())}),
		fx("ch-05a-lateral-null", []ChainSpec{fwdChain("drop", lat())}),
		fx("ch-05b-lateral-bridge-off", []ChainSpec{fwdChain("drop", lat())}, Sysctl(model.Sysctl{BridgeNfCallIptables: &zero})),
		fx("ch-05c-lateral-bridge-on", []ChainSpec{fwdChain("drop", lat())}, Sysctl(model.Sysctl{BridgeNfCallIptables: &one})),
		fx("ch-06-lateral-docker-origin", []ChainSpec{fwdChain("drop", R("accept", InIf("docker0"), OutIf("docker0"), Origin("docker")))}),
		fx("ch-07-virtual-iface-out", []ChainSpec{fwdChain("drop", R("accept", OutIf("docker0")))}),
		fx("ch-08-lateral-shadowed", []ChainSpec{fwdChain("drop", R("drop"), lat())}),
		{name: "ch-09-ipv6-bypass-global", server: chServer, chains: []ChainSpec{drop4}, ip6: []ChainSpec{in6},
			opts: ip6Opts("global", "2001:db8::20/64")},
		{name: "ch-10-ipv6-bypass-link-local", server: chServer, chains: []ChainSpec{drop4}, ip6: []ChainSpec{in6},
			opts: ip6Opts("link", "fe80::20/64")},
		{name: "ch-11-ipv6-disabled", server: chServer, chains: []ChainSpec{drop4}, ip6: []ChainSpec{in6},
			opts: ip6Opts("global", "2001:db8::20/64", Sysctl(model.Sysctl{DisableIPv6: &one}))},
		{name: "ch-12-nft-inet-input-drop", server: chServer, nft: []ChainSpec{Inet(Base("filter", "input", "input", 0, "drop")),
			Inet(Base("filter", "forward", "forward", 0, "drop"))}, opts: ip6Opts("global", "2001:db8::20/64")},
		{name: "ch-13-nft-inet-forward-accept", server: chServer, nft: []ChainSpec{Inet(Base("filter", "input", "input", 0, "drop")),
			Inet(Base("filter", "forward", "forward", 0, "accept"))}, opts: []CtxOpt{Sysctl(model.Sysctl{IPForward: &one, IPv6Forward: &one})}},
		{name: "ch-14-ipv6-missing-listen", server: chServer, chains: []ChainSpec{drop4}, ip6: []ChainSpec{in6},
			opts: append(ip6Opts("global", "2001:db8::20/64"), Status("LISTENING_SOCKETS", "not_available"))},
	}
}
