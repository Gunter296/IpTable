package reach

import (
	"testing"

	. "itablev2/engine/internal/policy/rrtest"
)

func TestByRule_TwoPathsOneCovered(t *testing.T) {
	res := analyze(t,
		Base("filter", "INPUT", "input", 0, "accept",
			R("jump", Src("10.0.0.0/24"), Target("USR")),
			R("drop", Src("10.0.0.0/24")),
			R("jump", Src("10.0.0.0/24"), Target("USR"))),
		User("filter", "USR", R("accept", Src("10.0.0.0/24"))))
	m := ByRule(res)
	rr := m[at(t, res, "USR", 1).Visit.Rule]
	if len(rr.Paths) != 2 {
		t.Fatalf("kỳ vọng 2 đường, có %d", len(rr.Paths))
	}
	if rr.CoveredAll {
		t.Fatal("chỉ bị che trên một đường thì không CoveredAll (D-037)")
	}
}

func TestByRule_TwoPathsBothCovered(t *testing.T) {
	res := analyze(t,
		Base("filter", "INPUT", "input", 0, "accept",
			R("drop", Src("10.0.0.0/24")),
			R("jump", Src("10.0.0.0/24"), Target("USR")),
			R("accept", Src("10.0.1.0/24")),
			R("jump", Src("10.0.1.0/24"), Target("USR"))),
		User("filter", "USR", R("accept", Src("10.0.0.0/23"))))
	rr := ByRule(res)[at(t, res, "USR", 1).Visit.Rule]
	if !rr.CoveredAll || !rr.AnyOppositeAction {
		t.Fatalf("CoveredAll=%v AnyOpposite=%v", rr.CoveredAll, rr.AnyOppositeAction)
	}
}

func TestByRule_NoReachByJumpAll(t *testing.T) {
	res := analyze(t,
		Base("filter", "INPUT", "input", 0, "accept", R("jump", Src("10.0.0.0/8"), Target("USR"))),
		User("filter", "USR", R("accept", Src("192.168.0.0/16"))))
	rr := ByRule(res)[at(t, res, "USR", 1).Visit.Rule]
	if !rr.NoReachByJumpAll || !rr.CoveredAll {
		t.Fatalf("%+v", rr)
	}
}

func TestByRule_ReturnIsNotOpposite(t *testing.T) {
	res := analyze(t, Base("filter", "INPUT", "input", 0, "accept",
		R("return", Src("10.0.0.0/24")), R("accept", Src("10.0.0.0/24"))))
	rr := ByRule(res)[at(t, res, "INPUT", 2).Visit.Rule]
	if !rr.CoveredAll || rr.AnyOppositeAction || !rr.HasReturn {
		t.Fatalf("%+v", rr)
	}
}
