package trace

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"itablev2/engine/internal/model"
	"itablev2/engine/internal/walk"
)

// runHookOn chạy runner trên các chain, trả runner và verdict.
func runHookOn(t *testing.T, ctx context.Context, hook string, p Packet, chains ...model.Chain) (*runner, string, error) {
	t.Helper()
	rs := []model.Ruleset{{Chains: chains}}
	r := newRunner(ctx, walk.NewWalker(rs, "ip"))
	v, err := r.runHook(hook, p)
	return r, v, err
}

// actions trả chuỗi "chain:pos:action" của các Step.
func actions(r *runner) string {
	var out []string
	for _, s := range r.steps {
		out = append(out, fmt.Sprintf("%s:%d:%s", s.Chain, s.Position, s.Action))
	}
	return strings.Join(out, ",")
}

func TestRun_AcceptSSH(t *testing.T) {
	r, v, err := runHookOn(t, context.Background(), "input", pkt("8.8.8.8", "10.0.0.5", 22),
		baseChain("ip", "filter", "INPUT", "input", 0, "drop", rule(1, "accept", proto("tcp"), dport(22, 22))))
	if err != nil || v != "accept" || actions(r) != "INPUT:1:accept" || r.steps[0].Certainty != "matched" {
		t.Fatalf("v=%s err=%v steps=%s", v, err, actions(r))
	}
}

func TestRun_DropBeforeAccept(t *testing.T) {
	r, v, _ := runHookOn(t, context.Background(), "input", pkt("1.2.3.4", "10.0.0.5", 22),
		baseChain("ip", "filter", "INPUT", "input", 0, "accept",
			rule(1, "drop", src("1.2.3.4/32")), rule(2, "accept", proto("tcp"), dport(22, 22))))
	if v != "drop" || actions(r) != "INPUT:1:drop" {
		t.Fatalf("v=%s steps=%s", v, actions(r))
	}
}

func TestRun_JumpAndReturn(t *testing.T) {
	r, v, _ := runHookOn(t, context.Background(), "input", pkt("1.2.3.4", "10.0.0.5", 22),
		baseChain("ip", "filter", "INPUT", "input", 0, "drop",
			rule(1, "jump", target("USER"), proto("tcp")), rule(2, "accept")),
		userChain("ip", "filter", "USER", rule(1, "return")))
	if v != "accept" || actions(r) != "INPUT:1:jump,USER:1:return,INPUT:2:accept" {
		t.Fatalf("v=%s steps=%s", v, actions(r))
	}
}

func TestRun_JumpNotTaken(t *testing.T) {
	r, _, _ := runHookOn(t, context.Background(), "input", pkt("1.2.3.4", "10.0.0.5", 22),
		baseChain("ip", "filter", "INPUT", "input", 0, "drop",
			rule(1, "jump", target("USER"), src("9.9.9.9/32")), rule(2, "accept")),
		userChain("ip", "filter", "USER", rule(1, "drop")))
	if actions(r) != "INPUT:2:accept" {
		t.Fatalf("steps=%s", actions(r))
	}
}

func TestRun_Goto(t *testing.T) {
	r, v, _ := runHookOn(t, context.Background(), "input", pkt("1.2.3.4", "10.0.0.5", 22),
		baseChain("ip", "filter", "INPUT", "input", 0, "drop", rule(1, "goto", target("USER")), rule(2, "accept")),
		userChain("ip", "filter", "USER", rule(1, "log")))
	if v != "drop" || strings.Contains(actions(r), "INPUT:2") {
		t.Fatalf("goto không quay lại; v=%s steps=%s", v, actions(r))
	}
}

func TestRun_PolicyDrop(t *testing.T) {
	r, v, _ := runHookOn(t, context.Background(), "input", pkt("1.2.3.4", "10.0.0.5", 80),
		baseChain("ip", "filter", "INPUT", "input", 0, "drop", rule(1, "accept", dport(22, 22))))
	if v != "drop" || actions(r) != "INPUT:0:policy" {
		t.Fatalf("v=%s steps=%s", v, actions(r))
	}
}

func TestRun_PolicyAccept(t *testing.T) {
	_, v, _ := runHookOn(t, context.Background(), "input", pkt("1.2.3.4", "10.0.0.5", 80),
		baseChain("ip", "filter", "INPUT", "input", 0, "accept", rule(1, "drop", dport(22, 22))))
	if v != "accept" {
		t.Fatalf("v=%s", v)
	}
}

func TestRun_NoBaseChain_Accept(t *testing.T) {
	r, v, err := runHookOn(t, context.Background(), "input", pkt("1.2.3.4", "10.0.0.5", 80),
		baseChain("ip", "nat", "PREROUTING", "prerouting", -100, "accept"))
	if err != nil || v != "accept" || len(r.steps) != 0 {
		t.Fatalf("v=%s err=%v", v, err)
	}
}

func TestRun_AcceptContinuesToNextBaseChain(t *testing.T) {
	r, v, _ := runHookOn(t, context.Background(), "input", pkt("1.2.3.4", "10.0.0.5", 80),
		baseChain("ip", "mangle", "INPUT", "input", -150, "accept", rule(1, "accept")),
		baseChain("ip", "filter", "INPUT", "input", 0, "accept", rule(1, "drop")))
	if v != "drop" || actions(r) != "INPUT:1:accept,INPUT:1:drop" {
		t.Fatalf("v=%s steps=%s", v, actions(r))
	}
}

func TestRun_UnknownRuleSkipped(t *testing.T) {
	r, v, _ := runHookOn(t, context.Background(), "input", pkt("1.2.3.4", "10.0.0.5", 80),
		baseChain("ip", "filter", "INPUT", "input", 0, "accept", rule(1, "drop", overApprox())))
	if v != "accept" || len(r.steps) != 1 || r.steps[0].Certainty != "uncertain" {
		t.Fatalf("v=%s steps=%+v", v, r.steps)
	}
	if !r.reasons["rule:"+r.steps[0].RuleFP] {
		t.Fatalf("thiếu lý do rule:<fp>: %v", r.reasons)
	}
}

func TestRun_JumpLoop(t *testing.T) {
	r, _, err := runHookOn(t, context.Background(), "input", pkt("1.2.3.4", "10.0.0.5", 80),
		baseChain("ip", "filter", "INPUT", "input", 0, "accept", rule(1, "jump", target("A"))),
		userChain("ip", "filter", "A", rule(1, "jump", target("B"))),
		userChain("ip", "filter", "B", rule(1, "jump", target("A"))))
	if err != nil || !r.reasons["jump_loop:A"] {
		t.Fatalf("err=%v reasons=%v", err, r.reasons)
	}
}

func TestRun_DepthLimit(t *testing.T) {
	chains := []model.Chain{baseChain("ip", "filter", "INPUT", "input", 0, "accept", rule(1, "jump", target("C0")))}
	for i := 0; i < 40; i++ {
		chains = append(chains, userChain("ip", "filter", fmt.Sprintf("C%d", i), rule(1, "jump", target(fmt.Sprintf("C%d", i+1)))))
	}
	r, _, err := runHookOn(t, context.Background(), "input", pkt("1.2.3.4", "10.0.0.5", 80), chains...)
	if err != nil || !r.reasons["depth_limit"] {
		t.Fatalf("err=%v reasons=%v", err, r.reasons)
	}
}

func TestRun_ContextCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err := runHookOn(t, ctx, "input", pkt("1.2.3.4", "10.0.0.5", 80),
		baseChain("ip", "filter", "INPUT", "input", 0, "accept", rule(1, "accept")))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err=%v", err)
	}
}
