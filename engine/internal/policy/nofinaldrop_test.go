package policy

import (
	"strings"
	"testing"

	"itablev2/engine/internal/model"
)

// nfd chạy NO-FINAL-DROP trên context.
func nfd(ctx *Context) []model.Finding { return (&NoFinalDrop{}).Evaluate(ctx) }

func TestNoFinalDrop_PolicyDrop_Pass(t *testing.T) {
	ctx := newCtx(t, model.Context{}, baseChain("ip", "filter", "INPUT", "input", "drop", rule(1, "accept", proto("tcp"), dport(22, 22))))
	if fs := nfd(ctx); len(fs) != 0 {
		t.Fatalf("got %+v", fs)
	}
}

func TestNoFinalDrop_CatchAllDrop_Pass(t *testing.T) {
	ctx := newCtx(t, model.Context{}, baseChain("ip", "filter", "INPUT", "input", "accept",
		rule(1, "accept", proto("tcp"), dport(22, 22)), rule(2, "drop")))
	if fs := nfd(ctx); len(fs) != 0 {
		t.Fatalf("got %+v", fs)
	}
}

func TestNoFinalDrop_ConditionalDrop_Fail(t *testing.T) {
	ctx := newCtx(t, model.Context{}, baseChain("ip", "filter", "INPUT", "input", "accept",
		rule(1, "accept", proto("tcp"), dport(22, 22)), rule(2, "drop", inIf("lo"))))
	fs := nfd(ctx)
	if len(fs) != 1 || fs[0].Severity != "high" || fs[0].Subject.Scope != "chain" || *fs[0].Subject.Chain != "INPUT" {
		t.Fatalf("got %+v", fs)
	}
	if fs[0].SubjectKey != "ip|filter|INPUT" {
		t.Fatalf("subject_key %q", fs[0].SubjectKey)
	}
}

func TestNoFinalDrop_JumpToDropChain_Fail(t *testing.T) {
	ctx := newCtx(t, model.Context{},
		baseChain("ip", "filter", "INPUT", "input", "accept", rule(1, "jump", target("DROPALL"))),
		userChain("ip", "filter", "DROPALL", rule(1, "drop")))
	if fs := nfd(ctx); len(fs) != 1 {
		t.Fatalf("jump sang chain DROP không thay được rule cuối: %+v", fs)
	}
}

func TestNoFinalDrop_NftOneBaseChainDrops_Pass(t *testing.T) {
	ctx := newCtx(t, model.Context{},
		baseChain("ip", "filter", "input", "input", "accept"),
		baseChain("ip", "other", "input2", "input", "drop"))
	if fs := nfd(ctx); len(fs) != 0 {
		t.Fatalf("got %+v", fs)
	}
}

func TestNoFinalDrop_EvidenceListensFallThrough(t *testing.T) {
	lc := model.Context{Listens: []model.Listen{
		{Proto: "tcp", BindAddr: "*", Port: 3306, Exe: strp("/usr/sbin/mysqld")},
		{Proto: "tcp", BindAddr: "127.0.0.1", Port: 6379, Exe: strp("/usr/bin/redis-server")},
		{Proto: "tcp", BindAddr: "*", Port: 22, Exe: strp("/usr/sbin/sshd")},
	}}
	ctx := newCtx(t, lc, baseChain("ip", "filter", "INPUT", "input", "accept",
		rule(1, "drop", proto("tcp"), dport(22, 22))))
	fs := nfd(ctx)
	if len(fs) != 1 {
		t.Fatalf("got %+v", fs)
	}
	var details []string
	for _, e := range fs[0].Evidence {
		if e.Kind == "listen_socket" {
			details = append(details, e.Detail)
		}
	}
	if len(details) != 1 || details[0] != "tcp/3306 mysqld" {
		t.Fatalf("evidence listen sai: %v (6379 loopback và 22 bị chặn phải bỏ)", details)
	}
}

func TestNoFinalDrop_ListenTruncated_StillRuns(t *testing.T) {
	ctx := newCtx(t, model.Context{}, baseChain("ip", "filter", "INPUT", "input", "accept"))
	ctx.In.SectionStatus[SecListen] = "truncated"
	fs := nfd(ctx)
	if len(fs) != 1 {
		t.Fatalf("vẫn phải có finding: %+v", fs)
	}
	found := false
	for _, e := range fs[0].Evidence {
		if strings.Contains(e.Detail, "listen: unknown") {
			found = true
		}
	}
	if !found {
		t.Fatalf("thiếu evidence listen: unknown: %+v", fs[0].Evidence)
	}
}

func TestNoFinalDrop_V6OnlyListenOnIp6(t *testing.T) {
	lc := model.Context{Listens: []model.Listen{{Proto: "tcp", BindAddr: "::", Port: 111, Exe: strp("/sbin/rpcbind")}}}
	ctx := newCtx(t, lc,
		baseChain("ip", "filter", "INPUT", "input", "accept"),
		baseChain("ip6", "filter", "INPUT", "input", "accept"))
	fs := nfd(ctx)
	if len(fs) != 2 {
		t.Fatalf("ip và ip6 đều không đạt: %d", len(fs))
	}
	for _, f := range fs {
		n := 0
		for _, e := range f.Evidence {
			if e.Kind == "listen_socket" {
				n++
			}
		}
		if n != 1 {
			t.Fatalf("socket [::] dual-stack tính cho cả hai family: %+v", f.Evidence)
		}
	}
}

func TestNoFinalDrop_Meta(t *testing.T) {
	p := &NoFinalDrop{}
	if p.Code() != "NO-FINAL-DROP" || len(p.Required()) != 1 || p.OriginScope() != nil {
		t.Fatal("metadata sai")
	}
}
