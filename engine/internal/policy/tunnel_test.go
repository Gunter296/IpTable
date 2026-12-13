package policy

import (
	"testing"

	"itablev2/engine/internal/model"
)

// tunCtx dựng ctx INPUT ip với rule và cấu hình tunnel.controlled tuỳ chọn.
func tunCtx(t *testing.T, ctlRanges, ctlIfaces []string, rules ...model.Rule) *Context {
	t.Helper()
	ctx := inputCtx(t, model.Context{}, rules...)
	ctx.Cfg.Tunnel.Controlled.Ranges, ctx.Cfg.Tunnel.Controlled.Ifaces = ctlRanges, ctlIfaces
	return ctx
}

func TestTunnel_IfaceWg0Medium(t *testing.T) {
	ctx := tunCtx(t, nil, nil, rule(1, "accept", inIf("wg0"), src("10.8.0.5"), proto("tcp"), dport(443, 443)))
	f := mustOne(t, (&Tunnel{}).Evaluate(ctx))
	if f.Severity != "medium" || f.PolicyCode != "TUNNEL" {
		t.Fatalf("%+v", f)
	}
}

func TestTunnel_Wg0Port22High(t *testing.T) {
	ctx := tunCtx(t, nil, nil, rule(1, "accept", inIf("wg0"), proto("tcp"), dport(22, 22)))
	if f := mustOne(t, (&Tunnel{}).Evaluate(ctx)); f.Severity != "high" {
		t.Fatalf("%+v", f)
	}
}

func TestTunnel_NoSrcHigh(t *testing.T) {
	ctx := tunCtx(t, nil, nil, rule(1, "accept", inIf("tun0"), proto("tcp"), dport(443, 443)))
	if f := mustOne(t, (&Tunnel{}).Evaluate(ctx)); f.Severity != "high" {
		t.Fatalf("%+v", f)
	}
}

func TestTunnel_ControlledIfaceDowngrades(t *testing.T) {
	ctx := tunCtx(t, nil, []string{"wg0"}, rule(1, "accept", inIf("wg0"), src("10.8.0.5"), proto("tcp"), dport(443, 443)))
	if f := mustOne(t, (&Tunnel{}).Evaluate(ctx)); f.Severity != "low" {
		t.Fatalf("Medium → Low: %+v", f)
	}
	ctx = tunCtx(t, nil, []string{"wg0"}, rule(1, "accept", inIf("wg0"), proto("tcp"), dport(22, 22)))
	f := mustOne(t, (&Tunnel{}).Evaluate(ctx))
	if f.Severity != "medium" {
		t.Fatalf("High → Medium: %+v", f)
	}
	found := false
	for _, e := range f.Evidence {
		found = found || e.Detail == "VPN đã kiểm soát: iface wg0"
	}
	if !found {
		t.Fatalf("thiếu evidence VPN đã kiểm soát: %+v", f.Evidence)
	}
}

func TestTunnel_PartiallyControlledSplits(t *testing.T) {
	ctx := tunCtx(t, []string{"10.8.0.0/24"}, nil, rule(1, "accept", inIf("wg0"), src("10.8.0.0/23"), proto("tcp"), dport(443, 443)))
	fs := (&Tunnel{}).Evaluate(ctx)
	if len(fs) != 2 || fs[0].FindingKey == fs[1].FindingKey {
		t.Fatalf("%+v", fs)
	}
	sev := map[string]bool{}
	for _, f := range fs {
		sev[f.Severity] = true
	}
	if !sev["low"] && !sev["medium"] {
		t.Fatalf("%v", sev)
	}
}

func TestTunnel_RangeFromConfig(t *testing.T) {
	ctx := tunCtx(t, nil, nil, rule(1, "accept", src("10.99.0.5"), proto("tcp"), dport(443, 443)))
	ctx.Cfg.Tunnel.Ranges = []string{"10.99.0.0/16"}
	mustOne(t, (&Tunnel{}).Evaluate(ctx))
}

func TestTunnel_Tunl0Ignored(t *testing.T) {
	ctx := tunCtx(t, nil, nil, rule(1, "accept", inIf("tunl0"), src("10.8.0.5"), proto("tcp"), dport(443, 443)))
	if len((&Tunnel{}).Evaluate(ctx)) != 0 {
		t.Fatal("tunl0 không phải tunnel")
	}
}

func TestTunnel_CalicoChainExempt(t *testing.T) {
	ctx := newCtx(t, model.Context{}, baseChain("ip", "filter", "INPUT", "input", "drop", rule(1, "jump", target("cali-INPUT"))),
		userChain("ip", "filter", "cali-INPUT", rule(1, "accept", inIf("wg0"), proto("tcp"), dport(22, 22))))
	if len((&Tunnel{}).Evaluate(ctx)) != 0 {
		t.Fatal("chain cali-* được miễn")
	}
}

func TestTunnel_NonUserIgnored(t *testing.T) {
	ctx := tunCtx(t, nil, nil, rule(1, "accept", inIf("wg0"), proto("tcp"), dport(22, 22), tag("docker")))
	if len((&Tunnel{}).Evaluate(ctx)) != 0 {
		t.Fatal("TUNNEL chỉ áp rule user")
	}
}

func TestTunnel_Meta(t *testing.T) {
	p := &Tunnel{}
	if p.Code() != "TUNNEL" || len(p.OriginScope()) != 1 || !p.DependsOnReach("rule") || len(p.Required()) != 1 {
		t.Fatal("meta sai")
	}
}
