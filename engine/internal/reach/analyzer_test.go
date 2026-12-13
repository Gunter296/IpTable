package reach

import (
	"testing"

	"itablev2/engine/internal/model"
	. "itablev2/engine/internal/policy/rrtest"
	"itablev2/engine/internal/walk"
)

// analyze duyệt hook input của family ip rồi chạy Analyze.
func analyze(t *testing.T, chains ...ChainSpec) []VisitResult {
	t.Helper()
	rs := RS("ip", chains...)
	visits, _ := walk.NewWalker(rs, "ip").Visits("input")
	return Analyze(visits, "ip")
}

// at tìm kết quả của rule theo chain và position.
func at(t *testing.T, res []VisitResult, chain string, pos int) VisitResult {
	t.Helper()
	for _, r := range res {
		if r.Visit.Chain.Name == chain && r.Visit.Rule.Position == pos {
			return r
		}
	}
	t.Fatalf("không có rule %s#%d", chain, pos)
	return VisitResult{}
}

// positions liệt kê position các rule che.
func positions(rs []*model.Rule) []int {
	out := []int{}
	for _, r := range rs {
		out = append(out, r.Position)
	}
	return out
}

func eqInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestAnalyze_ShadowCumulative(t *testing.T) {
	res := analyze(t, Base("filter", "INPUT", "input", 0, "accept",
		R("drop", Src("10.0.0.0/24")),
		R("drop", Src("10.0.0.128/25"), Proto("tcp"), Dport(22, 22)),
		R("drop", Src("10.0.1.0/24")),
		R("accept", Src("10.0.0.0/23"), Proto("tcp"), Dport(22, 22))))
	r4 := at(t, res, "INPUT", 4)
	if !r4.Covered || !eqInts(positions(r4.Covers), []int{1, 3}) {
		t.Fatalf("R4 covered=%v covers=%v", r4.Covered, positions(r4.Covers))
	}
	r2 := at(t, res, "INPUT", 2)
	if !r2.Covered || !eqInts(positions(r2.Covers), []int{1}) {
		t.Fatalf("R2 covered=%v covers=%v", r2.Covered, positions(r2.Covers))
	}
	if at(t, res, "INPUT", 1).Covered {
		t.Fatal("R1 không được bị che")
	}
}

func TestAnalyze_AcrossJump(t *testing.T) {
	res := analyze(t,
		Base("filter", "INPUT", "input", 0, "accept",
			R("drop", Src("10.0.0.0/24")), R("jump", Target("USR"))),
		User("filter", "USR", R("accept", Src("10.0.0.0/24"))))
	u := at(t, res, "USR", 1)
	if !u.Covered || !eqInts(positions(u.Covers), []int{1}) || u.Covers[0].Verdict.Kind != "drop" {
		t.Fatalf("covered=%v covers=%v", u.Covered, positions(u.Covers))
	}
}

func TestAnalyze_ReturnOnlyInFrame(t *testing.T) {
	res := analyze(t,
		Base("filter", "INPUT", "input", 0, "accept",
			R("jump", Target("USR")), R("accept", Src("10.0.0.0/24"))),
		User("filter", "USR",
			R("return", Src("10.0.0.0/24")), R("accept", Src("10.0.0.0/24"))))
	u := at(t, res, "USR", 2)
	if !u.Covered || !u.HasReturn {
		t.Fatalf("USR#2 covered=%v return=%v", u.Covered, u.HasReturn)
	}
	if at(t, res, "INPUT", 2).Covered {
		t.Fatal("rule INPUT sau jump không được bị che bởi RETURN trong chain con")
	}
}

func TestAnalyze_OverApproxNotCover(t *testing.T) {
	res := analyze(t, Base("filter", "INPUT", "input", 0, "accept",
		R("drop", Src("10.0.0.0/24"), OverApprox()),
		R("accept", Src("10.0.0.0/24"))))
	if at(t, res, "INPUT", 2).Covered {
		t.Fatal("rule che over_approx không được che")
	}
}

func TestAnalyze_OverApproxCanBeCovered(t *testing.T) {
	res := analyze(t, Base("filter", "INPUT", "input", 0, "accept",
		R("drop", Src("10.0.0.0/24")),
		R("accept", Src("10.0.0.0/24"), OverApprox())))
	if !at(t, res, "INPUT", 2).Covered {
		t.Fatal("rule over_approx vẫn có thể bị che")
	}
}

func TestAnalyze_NoReachByJump(t *testing.T) {
	res := analyze(t,
		Base("filter", "INPUT", "input", 0, "accept", R("jump", Src("10.0.0.0/8"), Target("USR"))),
		User("filter", "USR", R("accept", Src("192.168.0.0/16"))))
	u := at(t, res, "USR", 1)
	if !u.NoReachByJump || u.Covered || u.JumpRule == nil || u.JumpRule.Position != 1 {
		t.Fatalf("%+v", u)
	}
}

func TestAnalyze_NegSrcCovered(t *testing.T) {
	res := analyze(t, Base("filter", "INPUT", "input", 0, "accept",
		R("drop", Src("0.0.0.0/0"), Proto("tcp")),
		R("accept", NotSrc("10.0.0.0/8"), Proto("tcp"), Dport(22, 22))))
	if !at(t, res, "INPUT", 2).Covered {
		t.Fatal("phần bù vẫn phải bị che kín")
	}
}

func TestAnalyze_NegSrcNotCoverer(t *testing.T) {
	res := analyze(t, Base("filter", "INPUT", "input", 0, "accept",
		R("drop", NotSrc("10.0.0.0/8")),
		R("accept", Src("192.0.2.0/24"))))
	if at(t, res, "INPUT", 2).Covered {
		t.Fatal("rule che có src_neg không được dùng để che")
	}
}

func TestAnalyze_InIfOneWay(t *testing.T) {
	res := analyze(t, Base("filter", "INPUT", "input", 0, "accept",
		R("drop", Src("10.0.0.0/24"), InIf("eth0")),
		R("accept", Src("10.0.0.0/24"))))
	if at(t, res, "INPUT", 2).Covered {
		t.Fatal("-i eth0 không bao trùm rule không có -i")
	}
}

func TestAnalyze_AcceptDoesNotCrossBaseChains(t *testing.T) {
	res := analyze(t,
		Base("raw", "PREROUTING", "input", -300, "", R("accept", Src("10.0.0.0/24"))),
		Base("filter", "INPUT", "input", 0, "accept", R("drop", Src("10.0.0.0/24"))))
	if at(t, res, "INPUT", 1).Covered {
		t.Fatal("ACCEPT ở base chain trước không che rule ở base chain sau")
	}
}

func TestAnalyze_DropCrossesBaseChains(t *testing.T) {
	res := analyze(t,
		Base("raw", "PREROUTING", "input", -300, "", R("drop", Src("10.0.0.0/24"))),
		Base("filter", "INPUT", "input", 0, "accept", R("accept", Src("10.0.0.0/24"))))
	if !at(t, res, "INPUT", 1).Covered {
		t.Fatal("DROP ở base chain trước phải che")
	}
}
