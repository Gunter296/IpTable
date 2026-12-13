package policy

import (
	"sort"
	"testing"

	"itablev2/engine/internal/model"
	"itablev2/engine/internal/reach"
)

// visitOf trả VisitResult của rule ở vị trí pos trong chain tên name của family (path rỗng hoặc bất kỳ).
func visitOf(t *testing.T, ctx *Context, fam, chain string, pos int) reach.VisitResult {
	t.Helper()
	for _, vr := range ctx.Reach[fam].Results {
		if vr.Visit.Chain.Name == chain && vr.Visit.Rule.Position == pos {
			return vr
		}
	}
	t.Fatalf("không thấy rule %s#%d", chain, pos)
	return reach.VisitResult{}
}

// classifyIn phân loại nguồn của rule pos trong INPUT ip.
func classifyIn(t *testing.T, ctx *Context, pos int) SourceClass {
	t.Helper()
	return ClassifySource(ctx, "ip", visitOf(t, ctx, "ip", "INPUT", pos))
}

// strs trả CIDR đã sắp của tập.
func strs(c interface{ Strings() []string }) []string {
	s := c.Strings()
	sort.Strings(s)
	return s
}

// routeTo dựng route nội bộ ip bảng main.
func routeTo(dst string) model.Route {
	return model.Route{Family: "ip", Table: "main", Dst: strp(dst), Gateway: strp("192.0.2.1")}
}

// rtCtx dựng ctx INPUT ip với các rule và context cho trước.
func rtCtx(t *testing.T, c model.Context, rules ...model.Rule) *Context {
	t.Helper()
	return newCtx(t, c, baseChain("ip", "filter", "INPUT", "input", "drop", rules...))
}

func TestClassify_NegatedSrcComplement(t *testing.T) {
	cl := classifyIn(t, rtCtx(t, model.Context{}, rule(1, "accept", notSrc("10.0.0.0/8"), proto("tcp"), dport(22, 22))), 1)
	if cl.All || cl.Pub.Empty() || cl.Priv.Empty() {
		t.Fatalf("%+v", cl)
	}
	for _, want := range []string{"172.16.1.1", "192.168.1.1", "127.0.0.1"} {
		if !cl.Priv.Contains(mustAddr(want)) {
			t.Fatalf("Priv thiếu %s: %v", want, strs(cl.Priv))
		}
	}
	if cl.Priv.Contains(mustAddr("10.1.1.1")) || cl.Pub.Contains(mustAddr("10.1.1.1")) {
		t.Fatal("10/8 bị loại bởi phần phủ định")
	}
}

func TestClassify_ZeroZeroIsAll(t *testing.T) {
	cl := classifyIn(t, rtCtx(t, model.Context{}, rule(1, "accept", src("0.0.0.0/0"))), 1)
	if !cl.All {
		t.Fatalf("%+v", cl)
	}
}

func TestClassify_NullIsAll(t *testing.T) {
	cl := classifyIn(t, rtCtx(t, model.Context{}, rule(1, "accept")), 1)
	if !cl.All || !cl.Pub.Empty() {
		t.Fatalf("%+v", cl)
	}
}

func TestClassify_JumpNarrows(t *testing.T) {
	ctx := newCtx(t, model.Context{}, baseChain("ip", "filter", "INPUT", "input", "drop", rule(1, "jump", src("203.0.113.0/24"), target("CH"))),
		userChain("ip", "filter", "CH", rule(1, "accept", src("203.0.113.0/25"))))
	cl := ClassifySource(ctx, "ip", visitOf(t, ctx, "ip", "CH", 1))
	if got := strs(cl.Pub); len(got) != 1 || got[0] != "203.0.113.0/25" {
		t.Fatalf("Pub=%v", got)
	}
}

func TestClassify_ShadowedPartRemoved(t *testing.T) {
	ctx := rtCtx(t, model.Context{}, rule(1, "drop", src("203.0.113.0/25")), rule(2, "accept", src("203.0.113.0/24")))
	cl := classifyIn(t, ctx, 2)
	if got := strs(cl.Pub); len(got) != 1 || got[0] != "203.0.113.128/25" {
		t.Fatalf("Pub=%v", got)
	}
}

func TestClassify_FullyShadowedEmpty(t *testing.T) {
	ctx := rtCtx(t, model.Context{}, rule(1, "drop", src("203.0.113.0/24")), rule(2, "accept", src("203.0.113.0/25")))
	if cl := classifyIn(t, ctx, 2); !cl.Empty() {
		t.Fatalf("%+v", cl)
	}
}

func TestClassify_RoutePartialSplits(t *testing.T) {
	ctx := rtCtx(t, model.Context{Routes: []model.Route{routeTo("172.32.112.0/23")}}, rule(1, "accept", src("172.32.0.0/16")))
	cl := classifyIn(t, ctx, 1)
	if got := strs(cl.Fake); len(got) != 1 || got[0] != "172.32.112.0/23" {
		t.Fatalf("Fake=%v", got)
	}
	if cl.Pub.Empty() || cl.Pub.Contains(mustAddr("172.32.112.5")) {
		t.Fatalf("Pub phải trừ phần Fake: %v", cl.Pub.Strings())
	}
}

func TestClassify_Slash1RouteNotInternal(t *testing.T) {
	ctx := rtCtx(t, model.Context{Routes: []model.Route{routeTo("0.0.0.0/1"), routeTo("128.0.0.0/1")}}, rule(1, "accept", src("203.0.113.0/24")))
	if cl := classifyIn(t, ctx, 1); !cl.Fake.Empty() || cl.Pub.Empty() {
		t.Fatalf("%+v", cl)
	}
}

func TestClassify_DefaultRouteNotInternal(t *testing.T) {
	ctx := rtCtx(t, model.Context{Routes: []model.Route{{Family: "ip", Table: "main", Dst: nil}}}, rule(1, "accept", src("203.0.113.0/24")))
	if cl := classifyIn(t, ctx, 1); !cl.Fake.Empty() {
		t.Fatalf("%+v", cl)
	}
}

func TestRoutes_PolicyRoutingFromTable(t *testing.T) {
	c := model.Context{
		Interfaces: []model.Interface{{Name: "eth0", Addrs: []model.Addr{{Family: "ip", Cidr: "192.0.2.10/24"}}}},
		IPRules:    []model.IPRule{{Family: "ip", Priority: 100, Selector: strp("from 192.0.2.10"), Table: strp("100")}},
		Routes:     []model.Route{{Family: "ip", Table: "100", Dst: strp("203.0.113.0/24")}},
	}
	set, unknown := InternalRoutes(rtCtx(t, c), "ip")
	if unknown || set.Empty() || !set.Contains(mustAddr("203.0.113.9")) {
		t.Fatalf("set=%v unknown=%v", set.Strings(), unknown)
	}
}

func TestRoutes_FromNotSelfIgnored(t *testing.T) {
	c := model.Context{
		Interfaces: []model.Interface{{Name: "eth0", Addrs: []model.Addr{{Family: "ip", Cidr: "192.0.2.10/24"}}}},
		IPRules:    []model.IPRule{{Family: "ip", Priority: 100, Selector: strp("from 198.51.100.0/24"), Table: strp("100")}},
		Routes:     []model.Route{{Family: "ip", Table: "100", Dst: strp("203.0.113.0/24")}},
	}
	if set, _ := InternalRoutes(rtCtx(t, c), "ip"); !set.Empty() {
		t.Fatalf("from không chứa IP máy thì bỏ bảng: %v", set.Strings())
	}
}

func TestRoutes_FwmarkSetsUnknown(t *testing.T) {
	c := model.Context{
		IPRules: []model.IPRule{{Family: "ip", Priority: 100, Selector: strp("fwmark 0x1"), Table: strp("100")}},
		Routes:  []model.Route{{Family: "ip", Table: "100", Dst: strp("203.0.113.0/24")}},
	}
	set, unknown := InternalRoutes(rtCtx(t, c), "ip")
	if !unknown || !set.Empty() {
		t.Fatalf("set=%v unknown=%v", set.Strings(), unknown)
	}
	cl := classifyIn(t, rtCtx(t, c, rule(1, "accept", src("203.0.113.0/24"))), 1)
	if !cl.Partial {
		t.Fatalf("giao với bảng fwmark phải partial: %+v", cl)
	}
	cl = classifyIn(t, rtCtx(t, c, rule(1, "accept", src("198.51.100.0/24"))), 1)
	if cl.Partial && len(cl.Notes) > 0 && cl.Notes[len(cl.Notes)-1] == "có policy routing chưa xét" {
		t.Fatalf("không giao thì không partial: %+v", cl)
	}
}

func TestRoutes_LocalTableIgnored(t *testing.T) {
	c := model.Context{Routes: []model.Route{{Family: "ip", Table: "local", Dst: strp("203.0.113.0/24")}}}
	if set, _ := InternalRoutes(rtCtx(t, c), "ip"); !set.Empty() {
		t.Fatalf("bảng local bị loại: %v", set.Strings())
	}
}

func TestClassify_TunnelByIfaceAndRange(t *testing.T) {
	ctx := rtCtx(t, model.Context{}, rule(1, "accept", inIf("wg0"), src("10.8.0.5")))
	if cl := classifyIn(t, ctx, 1); cl.Tun.Empty() {
		t.Fatalf("-i wg0 là tunnel: %+v", cl)
	}
	ctx = rtCtx(t, model.Context{}, rule(1, "accept", src("10.9.0.5")))
	ctx.Cfg.Tunnel.Ranges = []string{"10.9.0.0/16"}
	if cl := classifyIn(t, ctx, 1); cl.Tun.Empty() {
		t.Fatalf("dải tunnel.ranges: %+v", cl)
	}
}

func TestClassify_Tunl0NotTunnel(t *testing.T) {
	ctx := rtCtx(t, model.Context{}, rule(1, "accept", inIf("tunl0"), src("10.8.0.5")))
	if cl := classifyIn(t, ctx, 1); !cl.Tun.Empty() {
		t.Fatalf("%+v", cl)
	}
}

func TestClassify_IPv6ULAIsPriv(t *testing.T) {
	ctx := newCtx(t, model.Context{}, baseChain("ip6", "filter", "INPUT", "input", "drop", rule(1, "accept", src("fd00::/8"))))
	cl := ClassifySource(ctx, "ip6", visitOf(t, ctx, "ip6", "INPUT", 1))
	if cl.Priv.Empty() || !cl.Pub.Empty() {
		t.Fatalf("%+v", cl)
	}
}

func TestClassify_UnexpandableSetPartial(t *testing.T) {
	set := "blocklist"
	ctx := rtCtx(t, model.Context{}, rule(1, "accept", func(r *model.Rule) { r.Match.SrcSet = &set }))
	cl := classifyIn(t, ctx, 1)
	if !cl.All || !cl.Partial {
		t.Fatalf("%+v", cl)
	}
}

func TestClassify_IPRangeIntersects(t *testing.T) {
	rng := "203.0.113.10-203.0.113.20"
	ctx := rtCtx(t, model.Context{}, rule(1, "accept", func(r *model.Rule) { r.Match.SrcRangeRaw = &rng }))
	cl := classifyIn(t, ctx, 1)
	if cl.All || !cl.Pub.Contains(mustAddr("203.0.113.15")) || cl.Pub.Contains(mustAddr("203.0.113.21")) || cl.Pub.Contains(mustAddr("203.0.113.9")) {
		t.Fatalf("Pub=%v", cl.Pub.Strings())
	}
}

func TestClassify_ReversedRangePartial(t *testing.T) {
	rng := "10.255.62.162-10.155.62.163"
	ctx := rtCtx(t, model.Context{}, rule(1, "accept", func(r *model.Rule) { r.Match.SrcRangeRaw = &rng }))
	if cl := classifyIn(t, ctx, 1); !cl.Partial {
		t.Fatalf("%+v", cl)
	}
}

func TestClassify_RoutesMissingPartial(t *testing.T) {
	ctx := rtCtx(t, model.Context{}, rule(1, "accept", src("203.0.113.0/24")))
	ctx.In.SectionStatus[SecRoutes] = "not_available"
	if cl := classifyIn(t, ctx, 1); !cl.Partial {
		t.Fatalf("%+v", cl)
	}
}

func TestParseIPRuleSelector(t *testing.T) {
	f, to, m, i := parseIPRuleSelector("from 10.0.0.1 to 10.1.0.0/16 fwmark 0x2 iif eth0")
	if f != "10.0.0.1" || to != "10.1.0.0/16" || m != "0x2" || i != "eth0" {
		t.Fatal(f, to, m, i)
	}
}

func TestParseSrcRange(t *testing.T) {
	set, ok := parseSrcRange("10.0.0.0-10.0.0.255", "ip")
	if !ok || len(set.Prefixes()) != 1 || set.Prefixes()[0].String() != "10.0.0.0/24" {
		t.Fatalf("%v %v", ok, set.Strings())
	}
	if _, ok := parseSrcRange("10.0.0.9-10.0.0.1", "ip"); ok {
		t.Fatal("đảo ngược phải lỗi")
	}
}

func TestBlockWidth(t *testing.T) {
	if blockWidth(mustSet("203.0.113.0/24", "198.51.100.0/30")) != 24 {
		t.Fatal("blockWidth sai")
	}
}
