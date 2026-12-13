package main

import "fmt"
import . "itablev2/engine/internal/policy/rrtest"

// agServer là IP server của nhóm gộp ngang.
const agServer = "203.0.113.10"

// agAccept dựng ACCEPT tcp dport lo-hi cho từng nguồn.
func agAccept(lo, hi int, srcs ...string) []RuleSpec {
	var rs []RuleSpec
	for _, s := range srcs {
		rs = append(rs, R("accept", Src(s), Proto("tcp"), Dport(lo, hi)))
	}
	return rs
}

// slash26s sinh bốn khối /26 liền nhau trong 10.0.third.0/24.
func slash26s(prefix string, third int) []string {
	var out []string
	for i := 0; i < 4; i++ {
		out = append(out, fmt.Sprintf("%s.%d.%d/26", prefix, third, i*64))
	}
	return out
}

// slash30s sinh n khối /30 liền nhau từ 203.0.113.0.
func slash30s(n int) []string {
	var out []string
	for i := 0; i < n; i++ {
		out = append(out, fmt.Sprintf("203.0.113.%d/30", i*4))
	}
	return out
}

// agFixtures liệt kê 9 ca nhóm gộp ngang và MANY-PORTS (spec aggregate mục 11; dải port tránh sensitive_ports để ra Medium).
func agFixtures() []fixture {
	fx := func(name string, rules ...RuleSpec) fixture {
		return fixture{name: name, server: agServer, chains: []ChainSpec{inChain("drop", rules...)}, opts: []CtxOpt{Status("ROUTES", "ok")}}
	}
	slash24s := []string{"10.0.0.0/24", "10.0.1.0/24", "10.0.2.0/24", "10.0.3.0/24"}
	eight := append(slash26s("10.0", 0), slash26s("10.0", 1)...)
	return []fixture{
		fx("ag-01-many-ports-single-rule", agAccept(30000, 65535, "10.0.0.0/24")...),
		fx("ag-02-many-ports-accumulate", append(append(agAccept(30000, 30799, "10.0.0.5/32"), agAccept(31000, 31799, "10.0.0.5/32")...), agAccept(32000, 32799, "10.0.0.5/32")...)...),
		fx("ag-03-many-ports-nested-inherit", append(agAccept(30000, 31499, "10.0.0.0/24"), agAccept(40000, 40599, "10.0.0.5/32")...)...),
		fx("ag-04-all-ports-no-many", append(agAccept(30000, 65535, "10.0.0.0/24"), R("accept", Src("10.0.0.0/24"), Proto("tcp")))...),
		fx("ag-05-four-slash24-broad", agAccept(80, 80, slash24s...)...),
		fx("ag-06-two-slash16-no-new", agAccept(80, 80, "10.0.0.0/16", "10.1.0.0/16")...),
		fx("ag-07-eight-slash26-broad-mgmt", agAccept(22, 22, eight...)...),
		fx("ag-08-shadowed-not-merged", append([]RuleSpec{R("drop", Src("10.0.3.0/24"), Proto("tcp"), Dport(80, 80))}, agAccept(80, 80, slash24s...)...)...),
		fx("ag-09-public-slash30-to-slash27", agAccept(80, 80, slash30s(8)...)...),
	}
}
