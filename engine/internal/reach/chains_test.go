package reach

import (
	"testing"

	. "itablev2/engine/internal/policy/rrtest"
	"itablev2/engine/internal/walk"
)

// unreached chạy Analyze trên hook input rồi UnreachedChains; trả map chain → kết quả.
func unreached(t *testing.T, chains ...ChainSpec) map[string]UnreachedChain {
	t.Helper()
	rs := RS("ip", chains...)
	visits, _ := walk.NewWalker(rs, "ip").Visits("input")
	out := map[string]UnreachedChain{}
	for _, u := range UnreachedChains(rs, "ip", Analyze(visits, "ip")) {
		out[u.Chain] = u
	}
	return out
}

func TestUnreached_NoReference(t *testing.T) {
	m := unreached(t,
		Base("filter", "INPUT", "input", 0, "accept", R("accept")),
		User("filter", "OLD", R("accept"), R("drop")))
	u, ok := m["OLD"]
	if !ok || u.Reason != "no_reference" || u.RuleCount != 2 {
		t.Fatalf("%+v", m)
	}
	if _, bad := m["INPUT"]; bad {
		t.Fatal("base chain không được báo")
	}
}

func TestUnreached_OnlyFromDead(t *testing.T) {
	m := unreached(t,
		Base("filter", "INPUT", "input", 0, "accept", R("accept")),
		User("filter", "A", R("jump", Target("B"))),
		User("filter", "B", R("accept")))
	if m["A"].Reason != "no_reference" || m["B"].Reason != "only_from_unreached" {
		t.Fatalf("%+v", m)
	}
}

func TestUnreached_JumpAfterCatchAll(t *testing.T) {
	m := unreached(t,
		Base("filter", "INPUT", "input", 0, "accept", R("drop"), R("jump", Target("USR"))),
		User("filter", "USR", R("accept")))
	u := m["USR"]
	if u.Reason != "all_jumps_dead" || len(u.Via) != 1 || u.Via[0].Verdict.Kind != "jump" {
		t.Fatalf("%+v", m)
	}
}

func TestUnreached_JumpConditionDisjoint(t *testing.T) {
	m := unreached(t,
		Base("filter", "INPUT", "input", 0, "accept", R("jump", Src("10.0.0.0/8"), Target("USR"))),
		User("filter", "USR", R("accept", Src("192.168.0.0/16"))))
	if _, ok := m["USR"]; ok {
		t.Fatal("chain được vào (rule bên trong không tới được là chuyện của rule)")
	}
}

func TestUnreached_Loop(t *testing.T) {
	m := unreached(t,
		Base("filter", "INPUT", "input", 0, "accept", R("accept")),
		User("filter", "A", R("jump", Target("B"))),
		User("filter", "B", R("jump", Target("A"))))
	if m["A"].Reason != "only_from_unreached" || m["B"].Reason != "only_from_unreached" {
		t.Fatalf("%+v", m)
	}
}

func TestUnreached_EmptyChain(t *testing.T) {
	m := unreached(t,
		Base("filter", "INPUT", "input", 0, "accept", R("accept")),
		User("filter", "EMPTY"))
	if u, ok := m["EMPTY"]; !ok || u.RuleCount != 0 {
		t.Fatalf("%+v", m)
	}
}

func TestUnreached_ReachedChainNotListed(t *testing.T) {
	m := unreached(t,
		Base("filter", "INPUT", "input", 0, "accept", R("jump", Target("USR"))),
		User("filter", "USR", R("accept")))
	if len(m) != 0 {
		t.Fatalf("%+v", m)
	}
}
