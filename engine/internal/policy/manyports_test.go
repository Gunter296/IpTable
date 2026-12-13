package policy

import (
	"strings"
	"testing"

	"itablev2/engine/internal/model"
	"itablev2/engine/internal/netset"
)

// inputChain dựng INPUT filter policy drop với các rule.
func inputChain(rules ...model.Rule) model.Chain {
	return baseChain("ip", "filter", "INPUT", "input", "drop", rules...)
}

// accPorts dựng ACCEPT tcp src dport lo-hi (src rỗng = mọi nguồn).
func accPorts(pos int, s string, lo, hi int, extra ...ropt) model.Rule {
	opts := []ropt{proto("tcp"), dport(lo, hi)}
	if s != "" {
		opts = append(opts, src(s))
	}
	r := rule(pos, "accept", append(opts, extra...)...)
	r.Fingerprint = "fp" + itoa(pos) + s
	return r
}

// manyOf chạy MANY-PORTS trên INPUT.
func manyOf(t *testing.T, rules ...model.Rule) []model.Finding {
	t.Helper()
	return (&ManyPorts{}).Evaluate(newCtx(t, model.Context{}, inputChain(rules...)))
}

func TestManyPorts_SingleRuleWideRangeMedium(t *testing.T) {
	f := mustOne(t, manyOf(t, accPorts(1, "10.0.0.0/24", 7000, 65535)))
	if f.Severity != "medium" || f.Subject.Scope != "exposure" || f.Subject.RefName == nil || *f.Subject.RefName != "10.0.0.0/24" || f.SubjectKey != "ip|10.0.0.0/24" {
		t.Fatalf("%+v", f)
	}
}

func TestManyPorts_ThreeRulesSameIPAccumulate(t *testing.T) {
	f := mustOne(t, manyOf(t, accPorts(1, "10.0.0.5/32", 1000, 1799), accPorts(2, "10.0.0.5/32", 2000, 2799), accPorts(3, "10.0.0.5/32", 3000, 3799)))
	if *f.Subject.RefName != "10.0.0.5/32" {
		t.Fatalf("%+v", f)
	}
}

func TestManyPorts_NestedSourceInheritsRange(t *testing.T) {
	f := mustOne(t, manyOf(t, accPorts(1, "10.0.0.0/24", 2000, 3499), accPorts(2, "10.0.0.5/32", 5000, 5599)))
	if *f.Subject.RefName != "10.0.0.5/32" {
		t.Fatalf("khối /24 chỉ 1500 port: %+v", f)
	}
}

func TestManyPorts_AllPortsExcluded(t *testing.T) {
	allp := rule(2, "accept", proto("tcp"), src("10.0.0.0/24"))
	allp.Fingerprint = "allp"
	if fs := manyOf(t, accPorts(1, "10.0.0.0/24", 1024, 65535), allp); len(fs) != 0 {
		t.Fatalf("%+v", fs)
	}
}

func TestManyPorts_ShadowedRuleNotCounted(t *testing.T) {
	drop := rule(1, "drop", proto("tcp"), src("10.0.0.0/24"), dport(1, 3000))
	drop.Fingerprint = "dr"
	if fs := manyOf(t, drop, accPorts(2, "10.0.0.0/24", 1, 3000)); len(fs) != 0 {
		t.Fatalf("rule bị che không được cộng: %+v", fs)
	}
}

func TestManyPorts_OverlapNoDoubleCount(t *testing.T) {
	if fs := manyOf(t, accPorts(1, "10.0.0.0/24", 1, 1500), accPorts(2, "10.0.0.0/24", 500, 1800)); len(fs) != 0 {
		t.Fatalf("hợp 1800 port: %+v", fs)
	}
}

func TestManyPorts_TcpUdpSeparate(t *testing.T) {
	udp := rule(2, "accept", proto("udp"), src("10.0.0.0/24"), dport(1, 1500))
	udp.Fingerprint = "udp"
	if fs := manyOf(t, accPorts(1, "10.0.0.0/24", 1, 1500), udp); len(fs) != 0 {
		t.Fatalf("%+v", fs)
	}
}

func TestManyPorts_PublicHigh(t *testing.T) {
	f := mustOne(t, manyOf(t, accPorts(1, "203.0.113.0/24", 1024, 65535)))
	if f.Severity != "high" {
		t.Fatalf("%+v", f)
	}
}

func TestManyPorts_SensitivePortHigh(t *testing.T) {
	f := mustOne(t, manyOf(t, accPorts(1, "10.0.0.0/24", 1, 2500)))
	if f.Severity != "high" {
		t.Fatalf("dải chứa port 22: %+v", f)
	}
}

func TestManyPorts_NestedOnlyWidestReported(t *testing.T) {
	f := mustOne(t, manyOf(t, accPorts(1, "10.0.0.0/24", 4000, 6499), accPorts(2, "10.0.0.0/25", 4000, 6499), accPorts(3, "10.0.0.5/32", 9000, 9099)))
	if *f.Subject.RefName != "10.0.0.0/24" {
		t.Fatalf("%+v", f)
	}
	child := false
	for _, e := range f.Evidence {
		child = child || strings.Contains(e.Detail, "10.0.0.5/32")
	}
	if !child {
		t.Fatalf("evidence phải liệt kê khối con có port riêng: %+v", f.Evidence)
	}
}

func TestManyPorts_ReachAware(t *testing.T) {
	if !(&ManyPorts{}).DependsOnReach("exposure") {
		t.Fatal("MANY-PORTS phải ReachAware")
	}
}

func TestShortRanges(t *testing.T) {
	if got := shortRanges(netset.NewPortSet([][2]int{{1024, 65535}})); got != "1024-65535" {
		t.Fatal(got)
	}
	if got := shortRanges(netset.NewPortSet([][2]int{{80, 80}, {22, 22}, {1000, 2000}})); got != "22,80,1000-2000" {
		t.Fatal(got)
	}
}
