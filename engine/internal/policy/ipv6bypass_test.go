package policy

import (
	"testing"

	"itablev2/engine/internal/model"
)

// v6Ctx dựng ctx ip6 INPUT cho các test IPV6-BYPASS: chain, socket [::]:111 và một địa chỉ IPv6 với scope.
func v6Ctx(t *testing.T, scope string, chains ...model.Chain) *Context {
	t.Helper()
	fam := "ip6"
	ctx := newCtx(t, model.Context{
		Listens:    []model.Listen{{Proto: "tcp", Family: &fam, BindAddr: "::", Port: 111, Exe: strp("/usr/sbin/rpcbind")}},
		Interfaces: []model.Interface{{Name: "eth0", Addrs: []model.Addr{{Family: "ip6", Cidr: "2001:db8::5/64", Scope: &scope}}}},
	}, chains...)
	return ctx
}

func TestIpv6Bypass_GlobalHigh(t *testing.T) {
	ctx := v6Ctx(t, "global", baseChain("ip6", "filter", "INPUT", "input", "accept"))
	f := mustOne(t, (&Ipv6Bypass{}).Evaluate(ctx))
	if f.Severity != "high" || f.PolicyCode != "IPV6-BYPASS" || f.SubjectKey != "ip6|filter|INPUT" || f.Subject.Scope != "chain" {
		t.Fatalf("%+v", f)
	}
	kinds := map[string]bool{}
	for _, e := range f.Evidence {
		kinds[e.Kind] = true
	}
	if !kinds["listen_socket"] || !kinds["address"] || !kinds["note"] {
		t.Fatalf("evidence thiếu: %+v", f.Evidence)
	}
}

func TestIpv6Bypass_LinkLocalLow(t *testing.T) {
	ctx := v6Ctx(t, "link", baseChain("ip6", "filter", "INPUT", "input", "accept"))
	ctx.In.Context.Interfaces[0].Addrs[0].Cidr = "fe80::1/64"
	if f := mustOne(t, (&Ipv6Bypass{}).Evaluate(ctx)); f.Severity != "low" {
		t.Fatalf("%+v", f)
	}
}

func TestIpv6Bypass_DisabledNone(t *testing.T) {
	ctx := withSysctl(v6Ctx(t, "global", baseChain("ip6", "filter", "INPUT", "input", "accept")), model.Sysctl{DisableIPv6: intp(1)})
	if fs := (&Ipv6Bypass{}).Evaluate(ctx); len(fs) != 0 {
		t.Fatalf("%+v", fs)
	}
}

func TestIpv6Bypass_SysctlNullStillReports(t *testing.T) {
	ctx := v6Ctx(t, "global", baseChain("ip6", "filter", "INPUT", "input", "accept"))
	f := mustOne(t, (&Ipv6Bypass{}).Evaluate(ctx))
	found := false
	for _, e := range f.Evidence {
		found = found || e.Detail == "disable_ipv6: unknown"
	}
	if !found {
		t.Fatalf("%+v", f.Evidence)
	}
}

func TestIpv6Bypass_LoopbackSocketOnly_None(t *testing.T) {
	ctx := v6Ctx(t, "global", baseChain("ip6", "filter", "INPUT", "input", "accept"))
	ctx.In.Context.Listens[0].BindAddr = "::1"
	if fs := (&Ipv6Bypass{}).Evaluate(ctx); len(fs) != 0 {
		t.Fatalf("%+v", fs)
	}
}

func TestIpv6Bypass_InetDropNone(t *testing.T) {
	ctx := v6Ctx(t, "global", baseChain("inet", "filter", "input", "input", "drop"))
	if fs := (&Ipv6Bypass{}).Evaluate(ctx); len(fs) != 0 {
		t.Fatalf("%+v", fs)
	}
}

func TestIpv6Bypass_RulesPresentNone(t *testing.T) {
	ctx := v6Ctx(t, "global", baseChain("ip6", "filter", "INPUT", "input", "accept", rule(1, "accept", proto("tcp"), dport(22, 22))))
	if fs := (&Ipv6Bypass{}).Evaluate(ctx); len(fs) != 0 {
		t.Fatalf("D-042: ip6 INPUT có rule thì thuộc NO-FINAL-DROP: %+v", fs)
	}
}

func TestIpv6Bypass_NoChainEmptySection(t *testing.T) {
	ctx := v6Ctx(t, "global")
	ctx.In.SectionStatus[SecRulesetIP6] = "empty"
	f := mustOne(t, (&Ipv6Bypass{}).Evaluate(ctx))
	if f.SubjectKey != "ip6|filter|INPUT" || *f.Subject.Chain != "INPUT" || *f.Subject.Family != "ip6" {
		t.Fatalf("%+v", f)
	}
}

func TestIpv6Bypass_RequiredAcceptsEmptyViaStatus(t *testing.T) {
	p := &Ipv6Bypass{}
	want := map[string]bool{SecRulesetIP6: true, SecListen: true, SecInterfaces: true}
	for _, s := range p.Required() {
		delete(want, s)
	}
	if len(want) != 0 || p.Code() != "IPV6-BYPASS" || p.OriginScope() != nil || p.DependsOnReach("chain") {
		t.Fatal("meta sai")
	}
}
