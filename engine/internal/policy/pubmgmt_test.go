package policy

import (
	"testing"

	"itablev2/engine/internal/model"
)

// routeCtx dựng context với một route có dst.
func routeCtx(dst string) model.Context {
	return model.Context{Routes: []model.Route{{Family: "ip", Table: "main", Dst: strp(dst), Gateway: strp("10.221.169.1")}}}
}

func TestPubMgmt_PublicSSH(t *testing.T) {
	ctx := newCtx(t, model.Context{}, baseChain("ip", "filter", "INPUT", "input", "drop",
		rule(1, "accept", src("171.255.193.98/32"), proto("tcp"), dport(22, 22))))
	fs := (&PubMgmt{}).Evaluate(ctx)
	if len(fs) != 1 || fs[0].Severity != "critical" || fs[0].PolicyCode != "PUB-MGMT" || fs[0].Confidence != "full" {
		t.Fatalf("got %+v", fs)
	}
	if fs[0].Evidence[0].Kind != "address" {
		t.Fatalf("evidence sai: %+v", fs[0].Evidence)
	}
}

func TestPubMgmt_PrivateIgnored(t *testing.T) {
	ctx := newCtx(t, model.Context{}, baseChain("ip", "filter", "INPUT", "input", "drop",
		rule(1, "accept", src("10.0.0.0/8"), proto("tcp"), dport(22, 22))))
	if fs := (&PubMgmt{}).Evaluate(ctx); len(fs) != 0 {
		t.Fatalf("got %+v", fs)
	}
}

func TestPubMgmt_CGNATIsPublic(t *testing.T) {
	ctx := newCtx(t, model.Context{}, baseChain("ip", "filter", "INPUT", "input", "drop",
		rule(1, "accept", src("100.64.1.0/24"), proto("tcp"), dport(22, 22))))
	if fs := (&PubMgmt{}).Evaluate(ctx); len(fs) != 1 {
		t.Fatalf("CGNAT là public (D-133): %+v", fs)
	}
}

func TestPubMgmt_RoutedPublicIgnored(t *testing.T) {
	ctx := newCtx(t, routeCtx("172.32.112.0/23"), baseChain("ip", "filter", "INPUT", "input", "drop",
		rule(1, "accept", src("172.32.112.0/23"), proto("tcp"), dport(22, 22))))
	if fs := (&PubMgmt{}).Evaluate(ctx); len(fs) != 0 {
		t.Fatalf("dải có route nội bộ thuộc FAKE-PRIVATE: %+v", fs)
	}
}

func TestPubMgmt_IPv6ULAIgnored(t *testing.T) {
	ctx := newCtx(t, model.Context{}, baseChain("ip6", "filter", "INPUT", "input", "drop",
		rule(1, "accept", src("fd00::/8"), proto("tcp"), dport(22, 22))))
	if fs := (&PubMgmt{}).Evaluate(ctx); len(fs) != 0 {
		t.Fatalf("ULA không phải public: %+v", fs)
	}
	ctx = newCtx(t, model.Context{}, baseChain("ip6", "filter", "INPUT", "input", "drop",
		rule(1, "accept", src("2001:db8::/32"), proto("tcp"), dport(22, 22))))
	if fs := (&PubMgmt{}).Evaluate(ctx); len(fs) != 1 {
		t.Fatalf("2001:db8::/32 là public: %+v", fs)
	}
}

func TestPubMgmt_NullSrc_NotThisPolicy(t *testing.T) {
	ctx := newCtx(t, model.Context{}, baseChain("ip", "filter", "INPUT", "input", "drop",
		rule(1, "accept", proto("tcp"), dport(22, 22))))
	if fs := (&PubMgmt{}).Evaluate(ctx); len(fs) != 0 {
		t.Fatalf("src null thuộc ANY-MGMT: %+v", fs)
	}
}

func TestPubMgmt_OverApprox_Partial(t *testing.T) {
	ctx := newCtx(t, model.Context{}, baseChain("ip", "filter", "INPUT", "input", "drop",
		rule(1, "accept", src("171.255.193.98/32"), proto("tcp"), dport(22, 22), overApprox())))
	fs := (&PubMgmt{}).Evaluate(ctx)
	if len(fs) != 1 || fs[0].Confidence != "partial" {
		t.Fatalf("got %+v", fs)
	}
}

func TestPubMgmt_NonSensitivePortIgnored(t *testing.T) {
	ctx := newCtx(t, model.Context{}, baseChain("ip", "filter", "INPUT", "input", "drop",
		rule(1, "accept", src("171.255.193.98/32"), proto("tcp"), dport(80, 80))))
	if fs := (&PubMgmt{}).Evaluate(ctx); len(fs) != 0 {
		t.Fatalf("port 80 không nhạy cảm: %+v", fs)
	}
}

func TestPubMgmt_JumpNarrowsSource(t *testing.T) {
	usr := userChain("ip", "filter", "USR", rule(1, "accept", proto("tcp"), dport(22, 22)))
	ctx := newCtx(t, model.Context{}, baseChain("ip", "filter", "INPUT", "input", "drop",
		rule(1, "jump", src("10.0.0.0/8"), target("USR"))), usr)
	if fs := (&PubMgmt{}).Evaluate(ctx); len(fs) != 0 {
		t.Fatalf("nguồn hiệu lực là 10/8: %+v", fs)
	}
	usr2 := userChain("ip", "filter", "USR", rule(1, "accept", src("171.255.193.0/24"), proto("tcp"), dport(22, 22)))
	ctx = newCtx(t, model.Context{}, baseChain("ip", "filter", "INPUT", "input", "drop",
		rule(1, "jump", target("USR"))), usr2)
	fs := (&PubMgmt{}).Evaluate(ctx)
	if len(fs) != 1 {
		t.Fatalf("got %+v", fs)
	}
}

func TestPubMgmt_JumpIntersectsDisjoint(t *testing.T) {
	usr := userChain("ip", "filter", "USR", rule(1, "accept", src("171.255.193.0/24"), proto("tcp"), dport(22, 22)))
	ctx := newCtx(t, model.Context{}, baseChain("ip", "filter", "INPUT", "input", "drop",
		rule(1, "jump", src("8.8.0.0/16"), target("USR"))), usr)
	if fs := (&PubMgmt{}).Evaluate(ctx); len(fs) != 0 {
		t.Fatalf("giao rỗng: %+v", fs)
	}
}

func TestPubMgmt_Required(t *testing.T) {
	p := &PubMgmt{}
	if p.Code() != "PUB-MGMT" || len(p.Required()) != 2 || p.OriginScope() != nil {
		t.Fatal("metadata sai")
	}
}
