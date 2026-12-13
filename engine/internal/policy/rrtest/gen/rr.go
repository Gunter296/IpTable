package main

import . "itablev2/engine/internal/policy/rrtest"

// Các dải TEST-NET dùng trong fixture.
const (
	netA = "192.0.2.0/24"
	netB = "198.51.100.0/24"
	netC = "203.0.113.0/24"
)

// in dựng chain INPUT policy accept.
func in(rules ...RuleSpec) ChainSpec { return Base("filter", "INPUT", "input", 0, "accept", rules...) }

// rrFixtures liệt kê 14 ca nhóm quan hệ rule theo spec mục 11.
func rrFixtures() []fixture {
	ok := "ok"
	return []fixture{
		{name: "rr-01-accept-shadowed-by-drop", status: ok, chains: []ChainSpec{in(R("drop", Src(netA)), R("accept", Src("192.0.2.64/26"), Proto("tcp"), Dport(22, 22)))}},
		{name: "rr-02-drop-shadowed-by-accept", status: ok, chains: []ChainSpec{in(R("accept", Src(netA)), R("drop", Src("192.0.2.64/26")))}},
		{name: "rr-03-accept-redundant-by-accept", status: ok, chains: []ChainSpec{in(R("accept", Src(netA)), R("accept", Src("192.0.2.64/26")))}},
		{name: "rr-04-dead-after-drop", status: ok, chains: []ChainSpec{in(R("drop"), R("accept", Proto("tcp"), Dport(80, 80))),
			Base("filter", "FORWARD", "forward", 0, "accept", R("drop", InIf("eth9")), R("accept", Proto("tcp"), Dport(80, 80)))}},
		{name: "rr-05-unreached-chains", status: ok, chains: []ChainSpec{
			Base("filter", "INPUT", "input", 0, "drop", R("accept", Proto("tcp"), Dport(22, 22)), R("drop"), R("jump", Target("TAIL"))),
			User("filter", "ORPHAN", R("accept", Src(netA)), R("drop")),
			User("filter", "STEP1", R("jump", Target("STEP2"))),
			User("filter", "STEP2", R("accept", Src(netB)), R("drop", Src(netC))),
			User("filter", "TAIL", R("accept", Src(netA)))}},
		{name: "rr-06-cumulative-via-jump", status: ok, chains: []ChainSpec{in(R("drop", Src(netA)), R("jump", Target("CHILD"))),
			User("filter", "CHILD", R("accept", Src(netA)))}},
		{name: "rr-07-two-paths-one-covered", status: ok, chains: []ChainSpec{
			in(R("drop", Src(netA)), R("jump", Src(netA), Target("CHILD"))),
			Base("filter", "OUTPUT", "output", 0, "accept", R("jump", Target("CHILD"))),
			User("filter", "CHILD", R("accept", Src(netA)))}},
		{name: "rr-08-return-partial", status: ok, chains: []ChainSpec{in(R("jump", Target("USR"))),
			User("filter", "USR", R("return", Src("192.0.2.0/25")), R("drop", Src("192.0.2.128/25")), R("accept", Src(netA)))}},
		{name: "rr-09-over-approx", status: ok, chains: []ChainSpec{in(R("drop", Src(netA), OverApprox()), R("accept", Src(netA)),
			R("accept", Src(netB)), R("accept", Src(netB), OverApprox()))}},
		{name: "rr-10-side-condition-not-covering", status: ok, chains: []ChainSpec{in(R("drop", Src(netA), InIf("eth0")), R("accept", Src(netA)))}},
		{name: "rr-11-greedy-cover-set", status: ok, chains: []ChainSpec{in(R("drop", Src("192.0.2.0/25")), R("accept", Src(netB)),
			R("drop", Src("192.0.2.128/25")), R("accept", Src(netA)))}},
		{name: "rr-12-unreachable-by-jump", status: ok, chains: []ChainSpec{in(R("jump", Src(netA), Target("USR"))),
			User("filter", "USR", R("accept", Src(netB)))}},
		{name: "rr-13-key-stable-on-insert", status: ok, chains: []ChainSpec{in(R("accept", Src(netC)), R("drop", Src(netA)),
			R("accept", Src("192.0.2.64/26"), Proto("tcp"), Dport(22, 22)))}},
		{name: "rr-14-truncated", status: "truncated", chains: []ChainSpec{in(R("drop"), R("accept"))}},
	}
}
