package reach

import (
	"testing"

	"itablev2/engine/internal/model"
	"itablev2/engine/internal/netset"
)

// tr dựng rule thử với verdict kind và các tuỳ chọn.
func tr(kind string, opts ...func(*model.Rule)) *model.Rule {
	r := &model.Rule{Raw: "-A X", OriginTag: "user", MatchPrecision: "exact", EffectiveMatch: "normal", Occurrence: 1}
	r.Match.UnmodeledMatches = []string{}
	r.Verdict.Kind = kind
	for _, o := range opts {
		o(r)
	}
	return r
}

func tSrc(s ...string) func(*model.Rule) { return func(r *model.Rule) { r.Match.Src = s } }
func tNotSrc(s ...string) func(*model.Rule) {
	return func(r *model.Rule) { r.Match.Src, r.Match.SrcNeg = s, true }
}
func tProto(p string) func(*model.Rule) { return func(r *model.Rule) { r.Match.Proto = &p } }
func tDport(lo, hi int) func(*model.Rule) {
	return func(r *model.Rule) { r.Match.Dport = [][2]int{{lo, hi}} }
}
func tInIf(i string) func(*model.Rule) { return func(r *model.Rule) { r.Match.InIf = &i } }

func TestSpace_SubtractPartialSrc(t *testing.T) {
	a := FromRule(tr("accept", tSrc("10.0.0.0/23"), tProto("tcp"), tDport(22, 22)), "ip")
	b := FromRule(tr("drop", tSrc("10.0.0.0/24")), "ip")
	got := a.Subtract(b)
	if len(got) != 1 {
		t.Fatalf("kỳ vọng 1 hộp, có %d", len(got))
	}
	want, _ := netset.FromStrings([]string{"10.0.1.0/24"})
	if !got[0].Src.Covers(want) || !want.Covers(got[0].Src) {
		t.Fatalf("src còn lại %v", got[0].Src.Strings())
	}
}

func TestSpace_SubtractProtoAny(t *testing.T) {
	all := FromRule(tr("drop", tSrc("0.0.0.0/0")), "ip")
	tcp := FromRule(tr("drop", tSrc("0.0.0.0/0"), tProto("tcp")), "ip")
	if all.Subtract(tcp).Empty() {
		t.Fatal("trừ tcp khỏi mọi proto không được rỗng")
	}
	if !all.Subtract(tcp).Subtract(all).Empty() {
		t.Fatal("trừ thêm tất cả phải rỗng")
	}
}

func TestSpace_NegSrcComplement(t *testing.T) {
	neg := FromRule(tr("accept", tNotSrc("10.0.0.0/8"), tProto("tcp"), tDport(22, 22)), "ip")
	cover := FromRule(tr("drop", tSrc("0.0.0.0/0")), "ip")
	if !neg.Subtract(cover).Empty() {
		t.Fatal("phần bù phải bị che kín")
	}
}

func TestSpace_IntersectUnion(t *testing.T) {
	a := FromRule(tr("drop", tSrc("10.0.0.0/24")), "ip")
	b := FromRule(tr("drop", tSrc("10.0.1.0/24")), "ip")
	if !a.Intersect(b).Empty() {
		t.Fatal("hai /24 khác nhau phải giao rỗng")
	}
	if a.Union(b).Empty() {
		t.Fatal("hợp không được rỗng")
	}
}

func TestProtoSet_Ops(t *testing.T) {
	if !Protos("tcp").Intersect(Protos("udp")).Empty() {
		t.Fatal("tcp ∩ udp phải rỗng")
	}
	if AllProtos().Subtract(AllProtos()).Empty() != true {
		t.Fatal("all - all phải rỗng")
	}
	if Protos("tcp").Subtract(Protos("tcp")).Empty() != true {
		t.Fatal("tcp - tcp phải rỗng")
	}
}
