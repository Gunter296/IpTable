package policy

import (
	"testing"

	"itablev2/engine/internal/model"
)

// evalCode chạy policy phơi lộ theo mã trên ctx.
func evalCode(ctx *Context, code string) []model.Finding {
	if code == "PUB-MGMT" {
		return (&PubMgmt{}).Evaluate(ctx)
	}
	return newExposurePolicy(code).Evaluate(ctx)
}

// inputCtx dựng ctx INPUT ip với rule.
func inputCtx(t *testing.T, c model.Context, rules ...model.Rule) *Context {
	t.Helper()
	return newCtx(t, c, baseChain("ip", "filter", "INPUT", "input", "drop", rules...))
}

func TestPubMgmt_RoutesMissingStillRunsPartial(t *testing.T) {
	ctx := inputCtx(t, model.Context{}, rule(1, "accept", src("203.0.113.5"), proto("tcp"), dport(22, 22)))
	ctx.In.SectionStatus[SecRoutes] = "not_available"
	f := mustOne(t, evalCode(ctx, "PUB-MGMT"))
	if f.Confidence != "partial" {
		t.Fatalf("%+v", f)
	}
	if len(evalCode(ctx, "FAKE-PRIVATE")) != 0 {
		t.Fatal("FAKE-PRIVATE không có route thì rỗng")
	}
}

func TestPubMgmt_NegatedSrcPublicPart(t *testing.T) {
	ctx := inputCtx(t, model.Context{}, rule(1, "accept", notSrc("10.0.0.0/8"), proto("tcp"), dport(22, 22)))
	f := mustOne(t, evalCode(ctx, "PUB-MGMT"))
	if f.Severity != "critical" || f.Confidence != "full" {
		t.Fatalf("%+v", f)
	}
}

func TestPubMgmt_PolicyRoutingFwmarkPartial(t *testing.T) {
	c := model.Context{
		IPRules: []model.IPRule{{Family: "ip", Priority: 100, Selector: strp("fwmark 0x1"), Table: strp("100")}},
		Routes:  []model.Route{{Family: "ip", Table: "100", Dst: strp("203.0.113.0/24")}},
	}
	ctx := inputCtx(t, c, rule(1, "accept", src("203.0.113.5"), proto("tcp"), dport(22, 22)))
	if f := mustOne(t, evalCode(ctx, "PUB-MGMT")); f.Confidence != "partial" {
		t.Fatalf("%+v", f)
	}
}

func TestPubMgmt_ShadowedPartExcluded(t *testing.T) {
	ctx := inputCtx(t, model.Context{}, rule(1, "drop", src("203.0.113.0/24")), rule(2, "accept", src("203.0.113.0/24"), proto("tcp"), dport(22, 22)))
	if fs := evalCode(ctx, "PUB-MGMT"); len(fs) != 0 {
		t.Fatalf("phần bị DROP che không được chấm: %+v", fs)
	}
}

func TestAnyMgmt_NullSrcPort22(t *testing.T) {
	f := mustOne(t, evalCode(inputCtx(t, model.Context{}, rule(1, "accept", proto("tcp"), dport(22, 22))), "ANY-MGMT"))
	if f.Severity != "critical" || f.PolicyCode != "ANY-MGMT" {
		t.Fatalf("%+v", f)
	}
}

func TestAllPorts_NullSrcNoPortCritical(t *testing.T) {
	f := mustOne(t, evalCode(inputCtx(t, model.Context{}, rule(1, "accept")), "ALL-PORTS"))
	if f.Severity != "critical" {
		t.Fatalf("%+v", f)
	}
}

func TestAllPorts_PublicCritical_WideSecondary(t *testing.T) {
	ctx := inputCtx(t, model.Context{}, rule(1, "accept", src("203.0.113.5")))
	if f := mustOne(t, evalCode(ctx, "ALL-PORTS")); f.Severity != "critical" {
		t.Fatalf("%+v", f)
	}
	if f := mustOne(t, evalCode(ctx, "PUB-WIDE")); f.Severity != "high" {
		t.Fatalf("%+v", f)
	}
}

func TestAllPorts_PrivateHigh_NoBroad(t *testing.T) {
	ctx := inputCtx(t, model.Context{}, rule(1, "accept", src("10.0.0.0/16")))
	if f := mustOne(t, evalCode(ctx, "ALL-PORTS")); f.Severity != "high" {
		t.Fatalf("%+v", f)
	}
	if len(evalCode(ctx, "BROAD")) != 0 || len(evalCode(ctx, "BROAD-MGMT")) != 0 {
		t.Fatal("ALL-PORTS private không thêm BROAD")
	}
}

func TestPubWide_Slash24High(t *testing.T) {
	ctx := inputCtx(t, model.Context{}, rule(1, "accept", src("203.0.113.0/24"), proto("tcp"), dport(443, 443)))
	if f := mustOne(t, evalCode(ctx, "PUB-WIDE")); f.Severity != "high" {
		t.Fatalf("%+v", f)
	}
}

func TestPubSvc_Slash30Medium(t *testing.T) {
	ctx := inputCtx(t, model.Context{}, rule(1, "accept", src("203.0.113.0/30"), proto("tcp"), dport(443, 443)))
	if f := mustOne(t, evalCode(ctx, "PUB-SVC")); f.Severity != "medium" || len(evalCode(ctx, "PUB-WIDE")) != 0 {
		t.Fatalf("%+v", f)
	}
}

func TestPubWide_NoPortLimitHigh(t *testing.T) {
	ctx := inputCtx(t, model.Context{}, rule(1, "accept", src("203.0.113.5"), proto("icmp")))
	if len(evalCode(ctx, "ALL-PORTS")) != 0 {
		t.Fatal("icmp không phải allports")
	}
	mustOne(t, evalCode(ctx, "PUB-SVC"))
}

func TestFakePrivate_RouteSlash23AndPubMgmtRest(t *testing.T) {
	c := model.Context{Routes: []model.Route{routeTo("172.32.112.0/23")}}
	ctx := inputCtx(t, c, rule(1, "accept", src("172.32.0.0/16"), proto("tcp"), dport(3306, 3306)))
	f := mustOne(t, evalCode(ctx, "FAKE-PRIVATE"))
	if f.Severity != "high" {
		t.Fatalf("%+v", f)
	}
	hasRoute := false
	for _, e := range f.Evidence {
		hasRoute = hasRoute || e.Kind == "route"
	}
	if !hasRoute {
		t.Fatalf("thiếu evidence route: %+v", f.Evidence)
	}
	mustOne(t, evalCode(ctx, "PUB-MGMT"))
}

func TestFakePrivate_Slash1RouteNone(t *testing.T) {
	c := model.Context{Routes: []model.Route{routeTo("0.0.0.0/1")}}
	ctx := inputCtx(t, c, rule(1, "accept", src("172.32.0.0/16"), proto("tcp"), dport(3306, 3306)))
	if len(evalCode(ctx, "FAKE-PRIVATE")) != 0 {
		t.Fatal("route /1 không phải nội bộ")
	}
}

func TestFakePrivate_RoutesMissingSkipped(t *testing.T) {
	p := newExposurePolicy("FAKE-PRIVATE")
	found := false
	for _, s := range p.Required() {
		found = found || s == SecRoutes
	}
	if !found {
		t.Fatal("FAKE-PRIVATE phải cần ROUTES")
	}
}

func TestBroad_Slash16Medium(t *testing.T) {
	ctx := inputCtx(t, model.Context{}, rule(1, "accept", src("10.0.0.0/16"), proto("tcp"), dport(80, 80)))
	if f := mustOne(t, evalCode(ctx, "BROAD")); f.Severity != "medium" {
		t.Fatalf("%+v", f)
	}
}

// Theo D-259: một IP private /32 vào port quản trị vẫn là BROAD-MGMT.
func TestBroadMgmt_Slash32Port22High(t *testing.T) {
	ctx := inputCtx(t, model.Context{}, rule(1, "accept", src("10.221.214.5/32"), proto("tcp"), dport(22, 22)))
	if f := mustOne(t, evalCode(ctx, "BROAD-MGMT")); f.Severity != "high" {
		t.Fatalf("%+v", f)
	}
}

func TestBroadMgmt_Slash16Port22High(t *testing.T) {
	ctx := inputCtx(t, model.Context{}, rule(1, "accept", src("10.0.0.0/16"), proto("tcp"), dport(22, 22)))
	if f := mustOne(t, evalCode(ctx, "BROAD-MGMT")); f.Severity != "high" || len(evalCode(ctx, "BROAD")) != 0 {
		t.Fatalf("%+v", f)
	}
}

func TestBroad_Slash24Narrow_None(t *testing.T) {
	ctx := inputCtx(t, model.Context{}, rule(1, "accept", src("10.0.0.0/24"), proto("tcp"), dport(80, 80)))
	if len(evalCode(ctx, "BROAD")) != 0 {
		t.Fatal("/24 không rộng hơn /24")
	}
}

func TestBroad_IPRangeOver256(t *testing.T) {
	rng := "10.0.0.0-10.0.1.200"
	ctx := inputCtx(t, model.Context{}, rule(1, "accept", func(r *model.Rule) { r.Match.SrcRangeRaw = &rng }, proto("tcp"), dport(80, 80)))
	mustOne(t, evalCode(ctx, "BROAD"))
}

func TestBroad_KubeChainExempt(t *testing.T) {
	ctx := newCtx(t, model.Context{}, baseChain("ip", "filter", "INPUT", "input", "drop", rule(1, "jump", target("KUBE-SERVICES"))),
		userChain("ip", "filter", "KUBE-SERVICES", rule(1, "accept", src("10.0.0.0/8"), proto("tcp"), dport(80, 80))))
	if len(evalCode(ctx, "BROAD")) != 0 || len(evalCode(ctx, "BROAD-MGMT")) != 0 {
		t.Fatal("chain KUBE-* được miễn BROAD")
	}
}

func TestPubMgmt_NotExemptInDockerChain(t *testing.T) {
	ctx := newCtx(t, model.Context{}, baseChain("ip", "filter", "INPUT", "input", "drop", rule(1, "jump", target("DOCKER-USER"))),
		userChain("ip", "filter", "DOCKER-USER", rule(1, "accept", src("203.0.113.5"), proto("tcp"), dport(22, 22))))
	mustOne(t, evalCode(ctx, "PUB-MGMT"))
}

func TestBroad_NonUserOriginIgnored(t *testing.T) {
	ctx := inputCtx(t, model.Context{}, rule(1, "accept", src("10.0.0.0/16"), proto("tcp"), dport(80, 80), tag("docker")))
	if len(evalCode(ctx, "BROAD")) != 0 {
		t.Fatal("BROAD chỉ áp rule user")
	}
}

func TestExposure_NegatedSrcPubMgmtPrimaryBroadMgmtSecondary(t *testing.T) {
	ctx := inputCtx(t, model.Context{}, rule(1, "accept", notSrc("10.0.0.0/8"), proto("tcp"), dport(22, 22)))
	pm := mustOne(t, evalCode(ctx, "PUB-MGMT"))
	bm := mustOne(t, evalCode(ctx, "BROAD-MGMT"))
	if pm.SubjectKey != bm.SubjectKey {
		t.Fatalf("hai finding phải cùng subject_key để ghép chính/phụ: %q vs %q", pm.SubjectKey, bm.SubjectKey)
	}
}

func TestExposure_AllPortsPartsHaveDistinctKeys(t *testing.T) {
	ctx := inputCtx(t, model.Context{}, rule(1, "accept", notSrc("10.0.0.0/8")))
	fs := evalCode(ctx, "ALL-PORTS")
	if len(fs) != 2 || fs[0].FindingKey == fs[1].FindingKey {
		t.Fatalf("ALL-PORTS pub và priv phải có key khác nhau: %+v", fs)
	}
}

func TestExposure_InetOneFinding(t *testing.T) {
	ctx := newCtx(t, model.Context{}, baseChain("inet", "filter", "input", "input", "drop", rule(1, "accept", proto("tcp"), dport(22, 22))))
	f := mustOne(t, evalCode(ctx, "ANY-MGMT"))
	if *f.Subject.Rule == (model.RuleRef{}) || f.Subject.Rule.Family != "inet" {
		t.Fatalf("%+v", f)
	}
}

func TestExposure_ShadowedPartExcluded(t *testing.T) {
	ctx := inputCtx(t, model.Context{}, rule(1, "drop", src("203.0.113.0/25")), rule(2, "accept", src("203.0.113.0/24"), proto("tcp"), dport(443, 443)))
	f := mustOne(t, evalCode(ctx, "PUB-WIDE"))
	for _, e := range f.Evidence {
		if e.Kind == "address" {
			if cidrs, _ := e.Data["cidrs"].([]string); len(cidrs) != 1 || cidrs[0] != "203.0.113.128/25" {
				t.Fatalf("chỉ chấm phần còn lại: %v", cidrs)
			}
		}
	}
}

func TestExposure_OverApproxPartial(t *testing.T) {
	ctx := inputCtx(t, model.Context{}, rule(1, "accept", src("203.0.113.5"), proto("tcp"), dport(22, 22), overApprox()))
	if f := mustOne(t, evalCode(ctx, "PUB-MGMT")); f.Confidence != "partial" {
		t.Fatalf("%+v", f)
	}
}

func TestExposure_DuplicateIgnored(t *testing.T) {
	ctx := inputCtx(t, model.Context{}, rule(1, "accept", src("203.0.113.5"), proto("tcp"), dport(22, 22), occ(2)))
	if len(evalCode(ctx, "PUB-MGMT")) != 0 {
		t.Fatal("occurrence > 1 chỉ nhận DUPLICATE")
	}
}

func TestExposure_Meta(t *testing.T) {
	for _, code := range []string{"ANY-MGMT", "ALL-PORTS", "PUB-WIDE", "PUB-SVC", "BROAD-MGMT", "BROAD", "FAKE-PRIVATE"} {
		p := newExposurePolicy(code).(*exposurePolicy)
		if p.Code() != code || !p.DependsOnReach("rule") {
			t.Fatal(code)
		}
	}
	if sc := newExposurePolicy("BROAD").OriginScope(); len(sc) != 1 || sc[0] != "user" {
		t.Fatal("BROAD chỉ user")
	}
	if newExposurePolicy("PUB-WIDE").OriginScope() != nil {
		t.Fatal("PUB-WIDE mọi origin")
	}
}
