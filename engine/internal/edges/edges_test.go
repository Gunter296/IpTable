package edges

import (
	"testing"

	"itablev2/engine/internal/model"
	"itablev2/engine/internal/walk"
)

// ropt là tuỳ chọn dựng rule trong test.
type ropt func(r *model.Rule)

// rule dựng rule với verdict, fingerprint theo số thứ tự và các tuỳ chọn.
func rule(pos int, kind string, opts ...ropt) model.Rule {
	fp := "00000000000000" + string(rune('a'+pos/16%16)) + string(rune('a'+pos%16))
	r := model.Rule{Position: pos, Raw: "raw-" + kind, OriginTag: "user", MatchPrecision: "exact",
		EffectiveMatch: "normal", Fingerprint: fp, Occurrence: 1}
	r.Match.UnmodeledMatches = []string{}
	r.Verdict.Kind = kind
	for _, o := range opts {
		o(&r)
	}
	return r
}

func src(s ...string) ropt  { return func(r *model.Rule) { r.Match.Src = s } }
func dst(s ...string) ropt  { return func(r *model.Rule) { r.Match.Dst = s } }
func proto(p string) ropt   { return func(r *model.Rule) { r.Match.Proto = &p } }
func dport(lo, hi int) ropt { return func(r *model.Rule) { r.Match.Dport = [][2]int{{lo, hi}} } }
func inIf(i string) ropt    { return func(r *model.Rule) { r.Match.InIf = &i } }
func srcNeg() ropt          { return func(r *model.Rule) { r.Match.SrcNeg = true } }
func anyPort(p int) ropt    { return func(r *model.Rule) { r.Match.AnyPort = [][2]int{{p, p}} } }
func occ(n int) ropt        { return func(r *model.Rule) { r.Occurrence = n } }
func target(t string) ropt  { return func(r *model.Rule) { r.Verdict.Target = &t } }
func opt(k, v string) ropt {
	return func(r *model.Rule) { r.Verdict.Options = map[string]any{k: v} }
}

// base dựng base chain.
func base(table, name, hook string, prio int, rules ...model.Rule) model.Chain {
	h, p := hook, prio
	pol := "drop"
	return model.Chain{Family: "ip", Table: table, Name: name, Builtin: true, Hook: &h, Priority: &p, Policy: &pol, OriginTag: "user", Rules: rules}
}

// compute chạy Compute trên các chain cho family ip.
func compute(t *testing.T, ctx model.Context, chains ...model.Chain) []model.Edge {
	t.Helper()
	in := model.EngineInput{Server: model.Server{IP: "10.0.0.5"}, Context: ctx,
		Rulesets: []model.Ruleset{{Chains: chains}}}
	es, err := Compute(in, map[string]*walk.Walker{"ip": walk.NewWalker(in.Rulesets, "ip")})
	if err != nil {
		t.Fatal(err)
	}
	return es
}

func TestEdge_Partial(t *testing.T) {
	es := compute(t, model.Context{}, base("filter", "INPUT", "input", 0,
		rule(1, "drop", src("10.254.130.0/26")),
		rule(2, "accept", src("10.254.130.0/24"), proto("tcp"), dport(3306, 3306))))
	if len(es) != 1 || es[0].Effectiveness != "partial" {
		t.Fatalf("got %+v", es)
	}
	if es[0].BlockedBy[0].SrcCIDR != "10.254.130.0/26" {
		t.Fatalf("blocked_by %+v", es[0].BlockedBy)
	}
	if len(es[0].Src) != 2 || es[0].Src[0] != "10.254.130.64/26" {
		t.Fatalf("src còn lại %v", es[0].Src)
	}
}

func TestEdge_Effective(t *testing.T) {
	es := compute(t, model.Context{}, base("filter", "INPUT", "input", 0,
		rule(1, "accept", src("10.1.0.0/16"), proto("tcp"), dport(22, 22))))
	if len(es) != 1 || es[0].Effectiveness != "effective" || es[0].Kind != "input" || len(es[0].EdgeKey) != 24 {
		t.Fatalf("got %+v", es)
	}
	if es[0].Dport[0] != [2]int{22, 22} || es[0].Src[0] != "10.1.0.0/16" {
		t.Fatalf("edge sai: %+v", es[0])
	}
}

func TestEdge_Shadowed_NoEdge(t *testing.T) {
	es := compute(t, model.Context{}, base("filter", "INPUT", "input", 0,
		rule(1, "drop", src("10.0.0.0/8")),
		rule(2, "accept", src("10.1.0.0/16"), proto("tcp"), dport(22, 22))))
	if len(es) != 0 {
		t.Fatalf("che hoàn toàn thì không có cạnh: %+v", es)
	}
}

func TestEdge_BlockerOtherProto_Ignored(t *testing.T) {
	es := compute(t, model.Context{}, base("filter", "INPUT", "input", 0,
		rule(1, "drop", src("10.1.0.0/16"), proto("udp")),
		rule(2, "accept", src("10.1.0.0/16"), proto("tcp"), dport(22, 22))))
	if len(es) != 1 || es[0].Effectiveness != "effective" {
		t.Fatalf("got %+v", es)
	}
}

func TestEdge_BlockerWithInIf_Uncertain(t *testing.T) {
	es := compute(t, model.Context{}, base("filter", "INPUT", "input", 0,
		rule(1, "drop", src("10.1.0.0/16"), inIf("eth1")),
		rule(2, "accept", src("10.1.0.0/16"), proto("tcp"), dport(22, 22))))
	if len(es) != 1 || es[0].Effectiveness != "uncertain" {
		t.Fatalf("got %+v", es)
	}
}

func TestEdge_NegSrc_Uncertain(t *testing.T) {
	es := compute(t, model.Context{}, base("filter", "INPUT", "input", 0,
		rule(1, "accept", src("10.1.0.0/16"), srcNeg(), proto("tcp"), dport(22, 22))))
	if len(es) != 1 || es[0].Effectiveness != "uncertain" || !es[0].SrcNeg {
		t.Fatalf("got %+v", es)
	}
	es = compute(t, model.Context{}, base("filter", "INPUT", "input", 0,
		rule(1, "drop", src("10.1.0.0/16"), srcNeg()),
		rule(2, "accept", proto("tcp"), dport(22, 22))))
	if len(es) != 1 || es[0].Effectiveness != "uncertain" {
		t.Fatalf("blocker có src_neg: %+v", es)
	}
}

func TestEdge_AnyPort_Uncertain(t *testing.T) {
	es := compute(t, model.Context{}, base("filter", "INPUT", "input", 0,
		rule(1, "accept", proto("tcp"), anyPort(5000))))
	if len(es) != 1 || es[0].Effectiveness != "uncertain" || es[0].Dport[0] != [2]int{5000, 5000} {
		t.Fatalf("got %+v", es)
	}
}

func TestEdge_Duplicate_NoEdge(t *testing.T) {
	es := compute(t, model.Context{}, base("filter", "INPUT", "input", 0,
		rule(1, "accept", proto("tcp"), dport(22, 22)),
		rule(2, "accept", proto("tcp"), dport(22, 22), occ(2))))
	if len(es) != 1 {
		t.Fatalf("bản trùng không tạo cạnh: %d", len(es))
	}
}

func TestEdge_StateEstablishedOnly_NoEdge(t *testing.T) {
	st := func(r *model.Rule) { r.Match.State = []string{"ESTABLISHED", "RELATED"} }
	es := compute(t, model.Context{}, base("filter", "INPUT", "input", 0, rule(1, "accept", st)))
	if len(es) != 0 {
		t.Fatalf("rule chỉ ESTABLISHED không tạo cạnh: %+v", es)
	}
}

func TestEdge_JumpNarrowsSource(t *testing.T) {
	user := model.Chain{Family: "ip", Table: "filter", Name: "USR", OriginTag: "user",
		Rules: []model.Rule{rule(1, "accept", proto("tcp"), dport(22, 22))}}
	es := compute(t, model.Context{}, base("filter", "INPUT", "input", 0,
		rule(1, "jump", src("10.0.0.0/8"), target("USR"))), user)
	if len(es) != 1 || es[0].Src[0] != "10.0.0.0/8" || len(es[0].Path) != 1 {
		t.Fatalf("got %+v", es)
	}
}

func TestEdge_Publish(t *testing.T) {
	name := "web1"
	ctx := model.Context{DockerPublish: []model.DockerPublish{{ContainerName: &name, ContainerIP: strp("172.17.0.2"), ContainerPort: intp(80)}}}
	es := compute(t, ctx,
		base("nat", "PREROUTING", "prerouting", -100,
			rule(1, "nat", target("DNAT"), proto("tcp"), dport(8080, 8080), opt("to-destination", "172.17.0.2:80"))),
		base("filter", "FORWARD", "forward", 0,
			rule(1, "accept", dst("172.17.0.2/32"), proto("tcp"), dport(80, 80))))
	if len(es) != 1 || es[0].Kind != "publish" || es[0].PublishTarget == nil {
		t.Fatalf("got %+v", es)
	}
	pt := es[0].PublishTarget
	if pt.ContainerIP != "172.17.0.2" || pt.ContainerPort != 80 || pt.ContainerName == nil || *pt.ContainerName != "web1" {
		t.Fatalf("publish_target %+v", pt)
	}
	if es[0].Dport[0] != [2]int{8080, 8080} {
		t.Fatalf("dport cạnh publish là port host: %+v", es[0].Dport)
	}
}

func TestEdgeKey_StableOnInsert(t *testing.T) {
	r2 := rule(2, "accept", src("10.1.0.0/16"), proto("tcp"), dport(22, 22))
	before := compute(t, model.Context{}, base("filter", "INPUT", "input", 0, r2))
	r2b := r2
	r2b.Position = 3
	after := compute(t, model.Context{}, base("filter", "INPUT", "input", 0,
		rule(1, "accept", src("192.168.0.0/16"), proto("tcp"), dport(80, 80)), r2b))
	found := false
	for _, e := range after {
		if e.EdgeKey == before[0].EdgeKey {
			found = true
		}
	}
	if !found {
		t.Fatal("edge_key đổi khi chèn rule")
	}
}

func strp(s string) *string { return &s }
func intp(i int) *int       { return &i }

func TestPublishEdge_LoopbackBindNoEdge(t *testing.T) {
	d := rule(1, "nat", target("DNAT"), proto("tcp"), dport(8080, 8080), opt("to-destination", "172.17.0.2:80"), dst("127.0.0.1/32"))
	acc := rule(1, "accept", dst("172.17.0.2/32"), proto("tcp"), dport(80, 80))
	es := compute(t, model.Context{}, base("nat", "PREROUTING", "prerouting", -100, d), base("filter", "FORWARD", "forward", 0, acc))
	for _, e := range es {
		if e.Kind == "publish" {
			t.Fatalf("bind loopback không được có cạnh publish: %+v", e)
		}
	}
}
