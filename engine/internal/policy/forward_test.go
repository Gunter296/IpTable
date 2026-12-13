package policy

import (
	"testing"

	"itablev2/engine/internal/model"
)

// fwd dựng chain FORWARD với policy và rule.
func fwd(fam, pol string, rules ...model.Rule) model.Chain {
	return baseChain(fam, "filter", "FORWARD", "forward", pol, rules...)
}

func TestForwardOpen_PolicyAcceptMedium(t *testing.T) {
	ctx := newCtx(t, model.Context{}, fwd("ip", "accept"))
	f := mustOne(t, (&ForwardOpen{}).Evaluate(ctx))
	if f.Severity != "medium" || f.Subject.Scope != "chain" || f.PolicyCode != "FORWARD-OPEN" || f.SubjectKey != "ip|filter|FORWARD" {
		t.Fatalf("%+v", f)
	}
}

func TestForwardOpen_ForwardOffLow(t *testing.T) {
	ctx := withSysctl(newCtx(t, model.Context{}, fwd("ip", "accept")), model.Sysctl{IPForward: intp(0)})
	f := mustOne(t, (&ForwardOpen{}).Evaluate(ctx))
	if f.Severity != "low" || len(f.Evidence) == 0 {
		t.Fatalf("%+v", f)
	}
}

func TestForwardOpen_K8sLow(t *testing.T) {
	kubelet := "/usr/bin/kubelet"
	ctx := newCtx(t, model.Context{Processes: []model.Process{{Exe: kubelet}}}, fwd("ip", "accept"))
	if f := mustOne(t, (&ForwardOpen{}).Evaluate(ctx)); f.Severity != "low" {
		t.Fatalf("kubelet: %+v", f)
	}
	ctx = newCtx(t, model.Context{}, fwd("ip", "accept"), userChain("ip", "filter", "KUBE-FORWARD", rule(1, "accept")))
	if f := mustOne(t, (&ForwardOpen{}).Evaluate(ctx)); f.Severity != "low" {
		t.Fatalf("KUBE-FORWARD: %+v", f)
	}
}

func TestForwardOpen_SysctlNullEvidenceUnknown(t *testing.T) {
	ctx := newCtx(t, model.Context{}, fwd("ip", "accept"))
	f := mustOne(t, (&ForwardOpen{}).Evaluate(ctx))
	found := false
	for _, e := range f.Evidence {
		if e.Detail == "ip_forward: unknown" {
			found = true
		}
	}
	if f.Severity != "medium" || !found {
		t.Fatalf("%+v", f)
	}
}

func TestForwardOpen_RuleUnrestricted(t *testing.T) {
	ctx := newCtx(t, model.Context{}, fwd("ip", "drop", rule(1, "accept", inIf("eth0"), outIf("eth1"))))
	f := mustOne(t, (&ForwardOpen{}).Evaluate(ctx))
	if f.Severity != "medium" || f.Subject.Scope != "rule" {
		t.Fatalf("%+v", f)
	}
	ctx = withSysctl(newCtx(t, model.Context{}, fwd("ip", "drop", rule(1, "accept", inIf("eth0"), outIf("eth1")))), model.Sysctl{IPForward: intp(0)})
	if f := mustOne(t, (&ForwardOpen{}).Evaluate(ctx)); f.Severity != "low" {
		t.Fatalf("forward tắt phải Low: %+v", f)
	}
}

func TestForwardOpen_EstablishedOnlyIgnored(t *testing.T) {
	ctx := newCtx(t, model.Context{}, fwd("ip", "drop", rule(1, "accept", states("ESTABLISHED", "RELATED"))))
	if fs := (&ForwardOpen{}).Evaluate(ctx); len(fs) != 0 {
		t.Fatalf("%+v", fs)
	}
}

func TestForwardOpen_VirtualIfaceIgnored(t *testing.T) {
	ctx := newCtx(t, model.Context{}, fwd("ip", "drop", rule(1, "accept", outIf("docker0"))))
	if fs := (&ForwardOpen{}).Evaluate(ctx); len(fs) != 0 {
		t.Fatalf("%+v", fs)
	}
}

func TestForwardOpen_SameIfaceIsLateralNotOpen(t *testing.T) {
	ctx := newCtx(t, model.Context{}, fwd("ip", "drop", rule(1, "accept", inIf("br0"), outIf("br0"))))
	if fs := (&ForwardOpen{}).Evaluate(ctx); len(fs) != 0 {
		t.Fatalf("%+v", fs)
	}
}

func TestForwardOpen_SrcRestrictedIgnored(t *testing.T) {
	ctx := newCtx(t, model.Context{}, fwd("ip", "drop", rule(1, "accept", src("192.0.2.0/24"))))
	if fs := (&ForwardOpen{}).Evaluate(ctx); len(fs) != 0 {
		t.Fatalf("%+v", fs)
	}
}

func TestForwardOpen_InetOneFinding(t *testing.T) {
	c := fwd("inet", "accept")
	ctx := newCtx(t, model.Context{}, c)
	f := mustOne(t, (&ForwardOpen{}).Evaluate(ctx))
	if *f.Subject.Family != "inet" {
		t.Fatalf("%+v", f)
	}
}

func TestForwardOpen_InetTakesHigherSeverity(t *testing.T) {
	ctx := withSysctl(newCtx(t, model.Context{}, fwd("inet", "accept")), model.Sysctl{IPForward: intp(0), IPv6Forward: intp(1)})
	if f := mustOne(t, (&ForwardOpen{}).Evaluate(ctx)); f.Severity != "medium" {
		t.Fatalf("%+v", f)
	}
}

func TestForwardOpen_NftOneChainPasses(t *testing.T) {
	a := fwd("inet", "accept")
	b := baseChain("inet", "filter2", "fwd2", "forward", "accept", rule(1, "drop"))
	ctx := newCtx(t, model.Context{}, a, b)
	if fs := (&ForwardOpen{}).Evaluate(ctx); len(fs) != 0 {
		t.Fatalf("%+v", fs)
	}
}

func TestForwardOpen_ShadowedRuleNotReported(t *testing.T) {
	ctx := newCtx(t, model.Context{}, fwd("ip", "drop", rule(1, "drop"), rule(2, "accept", inIf("eth0"), outIf("eth1"))))
	if fs := (&ForwardOpen{}).Evaluate(ctx); len(fs) != 0 {
		t.Fatalf("%+v", fs)
	}
}

func TestForwardOpen_DockerOriginIgnored(t *testing.T) {
	ctx := newCtx(t, model.Context{}, fwd("ip", "drop", rule(1, "accept", inIf("eth0"), outIf("eth1"), tag("docker"))))
	if fs := (&ForwardOpen{}).Evaluate(ctx); len(fs) != 0 {
		t.Fatalf("%+v", fs)
	}
}

func TestForwardOpen_ViaJumpUserChain(t *testing.T) {
	ctx := newCtx(t, model.Context{}, fwd("ip", "drop", rule(1, "jump", target("USR"))),
		userChain("ip", "filter", "USR", rule(1, "accept", inIf("eth0"), outIf("eth1"))))
	f := mustOne(t, (&ForwardOpen{}).Evaluate(ctx))
	hasJump := false
	for _, e := range f.Evidence {
		if e.Kind == "related_rule" {
			hasJump = true
		}
	}
	if !hasJump {
		t.Fatalf("thiếu evidence jump: %+v", f.Evidence)
	}
}

func TestForwardOpen_Ip6UsesIpv6Forward(t *testing.T) {
	ctx := withSysctl(newCtx(t, model.Context{}, fwd("ip6", "accept")), model.Sysctl{IPForward: intp(1), IPv6Forward: intp(0)})
	if f := mustOne(t, (&ForwardOpen{}).Evaluate(ctx)); f.Severity != "low" {
		t.Fatalf("%+v", f)
	}
}

func TestReachAware_ForwardOpen(t *testing.T) {
	p := &ForwardOpen{}
	if p.DependsOnReach("chain") || !p.DependsOnReach("rule") {
		t.Fatal("ReachAware sai")
	}
	if p.Code() != "FORWARD-OPEN" || len(p.Required()) != 1 {
		t.Fatal("meta sai")
	}
}

// lateralCtx dựng ctx FORWARD với rule `-i br0 -o br0 -j ACCEPT` và giá trị br_netfilter cho trước.
func lateralCtx(t *testing.T, fam string, s model.Sysctl, extra ...ropt) *Context {
	t.Helper()
	opts := append([]ropt{inIf("br0"), outIf("br0")}, extra...)
	return withSysctl(newCtx(t, model.Context{}, fwd(fam, "drop", rule(1, "accept", opts...))), s)
}

func TestLateral_NullHigh(t *testing.T) {
	f := mustOne(t, (&ForwardLateral{}).Evaluate(lateralCtx(t, "ip", model.Sysctl{})))
	if f.Severity != "high" || f.PolicyCode != "FORWARD-LATERAL" || f.Subject.Scope != "rule" {
		t.Fatalf("%+v", f)
	}
	found := false
	for _, e := range f.Evidence {
		found = found || e.Detail == "br_netfilter: chưa biết"
	}
	if !found {
		t.Fatalf("thiếu evidence chưa biết: %+v", f.Evidence)
	}
}

func TestLateral_ZeroLow(t *testing.T) {
	f := mustOne(t, (&ForwardLateral{}).Evaluate(lateralCtx(t, "ip", model.Sysctl{BridgeNfCallIptables: intp(0)})))
	if f.Severity != "low" {
		t.Fatalf("%+v", f)
	}
}

func TestLateral_OneHigh(t *testing.T) {
	f := mustOne(t, (&ForwardLateral{}).Evaluate(lateralCtx(t, "ip", model.Sysctl{BridgeNfCallIptables: intp(1)})))
	if f.Severity != "high" {
		t.Fatalf("%+v", f)
	}
}

func TestLateral_NegatedIfaceNotLateral(t *testing.T) {
	ctx := withSysctl(newCtx(t, model.Context{}, fwd("ip", "drop", rule(1, "accept", inIfNeg("br0"), outIf("br0")))), model.Sysctl{})
	if fs := (&ForwardLateral{}).Evaluate(ctx); len(fs) != 0 {
		t.Fatalf("%+v", fs)
	}
}

func TestLateral_DockerOriginIgnored(t *testing.T) {
	ctx := lateralCtx(t, "ip", model.Sysctl{}, tag("docker"))
	if fs := (&ForwardLateral{}).Evaluate(ctx); len(fs) != 0 {
		t.Fatalf("%+v", fs)
	}
}

func TestLateral_ShadowedNotReported(t *testing.T) {
	ctx := newCtx(t, model.Context{}, fwd("ip", "drop", rule(1, "drop"), rule(2, "accept", inIf("br0"), outIf("br0"))))
	if fs := (&ForwardLateral{}).Evaluate(ctx); len(fs) != 0 {
		t.Fatalf("%+v", fs)
	}
}

func TestLateral_InetTakesHigher(t *testing.T) {
	ctx := withSysctl(newCtx(t, model.Context{}, fwd("inet", "drop", rule(1, "accept", inIf("br0"), outIf("br0")))),
		model.Sysctl{BridgeNfCallIptables: intp(0), BridgeNfCallIp6tables: intp(1)})
	if f := mustOne(t, (&ForwardLateral{}).Evaluate(ctx)); f.Severity != "high" {
		t.Fatalf("%+v", f)
	}
}

func TestLateral_WithDportNotLateral(t *testing.T) {
	ctx := lateralCtx(t, "ip", model.Sysctl{}, proto("tcp"), dport(80, 80))
	if fs := (&ForwardLateral{}).Evaluate(ctx); len(fs) != 0 {
		t.Fatalf("%+v", fs)
	}
}

func TestLateral_OnlyProtoStillLateral(t *testing.T) {
	ctx := lateralCtx(t, "ip", model.Sysctl{}, proto("tcp"))
	mustOne(t, (&ForwardLateral{}).Evaluate(ctx))
}

func TestLateral_SrcRestrictedNotLateral(t *testing.T) {
	ctx := lateralCtx(t, "ip", model.Sysctl{}, src("192.0.2.0/24"))
	if fs := (&ForwardLateral{}).Evaluate(ctx); len(fs) != 0 {
		t.Fatalf("%+v", fs)
	}
}

func TestLateral_NotHalvedByIpForward(t *testing.T) {
	ctx := lateralCtx(t, "ip", model.Sysctl{IPForward: intp(0), BridgeNfCallIptables: intp(1)})
	if f := mustOne(t, (&ForwardLateral{}).Evaluate(ctx)); f.Severity != "high" {
		t.Fatalf("%+v", f)
	}
}

func TestLateral_Ip6UsesIp6tablesKey(t *testing.T) {
	ctx := lateralCtx(t, "ip6", model.Sysctl{BridgeNfCallIptables: intp(1), BridgeNfCallIp6tables: intp(0)})
	if f := mustOne(t, (&ForwardLateral{}).Evaluate(ctx)); f.Severity != "low" {
		t.Fatalf("%+v", f)
	}
}

func TestLateral_ReachAwareAndMeta(t *testing.T) {
	p := &ForwardLateral{}
	if !p.DependsOnReach("rule") || p.Code() != "FORWARD-LATERAL" || len(p.OriginScope()) != 1 {
		t.Fatal("meta sai")
	}
}
