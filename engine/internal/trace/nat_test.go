package trace

import (
	"context"
	"net/netip"
	"testing"

	"itablev2/engine/internal/model"
	"itablev2/engine/internal/walk"
)

// natRunner dựng runner với địa chỉ local 10.0.0.5 trên các chain cho trước.
func natRunner(chains ...model.Chain) (*runner, model.EngineInput) {
	in := input(chains...)
	r := newRunner(context.Background(), walk.NewWalker(in.Rulesets, "ip"))
	r.local = localAddrs(in)
	return r, in
}

func TestDirection_LocalDstIsInput(t *testing.T) {
	_, in := natRunner()
	if d := direction(pkt("8.8.8.8", "10.0.0.5", 22), localAddrs(in)); d != "input" {
		t.Fatal(d)
	}
	if d := direction(pkt("8.8.8.8", "127.0.0.1", 22), localAddrs(in)); d != "input" {
		t.Fatalf("loopback là local: %s", d)
	}
}

func TestDirection_RemoteDstIsForward(t *testing.T) {
	_, in := natRunner()
	if d := direction(pkt("8.8.8.8", "172.17.0.2", 22), localAddrs(in)); d != "forward" {
		t.Fatal(d)
	}
}

func TestDirection_LocalSrcIsOutput(t *testing.T) {
	_, in := natRunner()
	if d := direction(pkt("10.0.0.5", "8.8.8.8", 22), localAddrs(in)); d != "output" {
		t.Fatal(d)
	}
}

func TestPrerouting_DnatRewritesDst(t *testing.T) {
	r, _ := natRunner(baseChain("ip", "nat", "PREROUTING", "prerouting", -100, "accept",
		rule(1, "nat", target("DNAT"), proto("tcp"), dport(80, 80), opt("to-destination", "172.17.0.2:8080"))))
	nat := &NATInfo{}
	np, err := r.applyPrerouting(pkt("8.8.8.8", "10.0.0.5", 80), nat)
	if err != nil {
		t.Fatal(err)
	}
	if nat.DnatTo != "172.17.0.2:8080" || np.Dst.String() != "172.17.0.2" || *np.Dport != 8080 {
		t.Fatalf("nat=%+v pkt=%+v", nat, np)
	}
	if len(r.steps) == 0 || r.steps[0].Action != "dnat" {
		t.Fatalf("steps=%+v", r.steps)
	}
}

func TestPrerouting_DnatWithoutPortKeepsDport(t *testing.T) {
	r, _ := natRunner(baseChain("ip", "nat", "PREROUTING", "prerouting", -100, "accept",
		rule(1, "nat", target("DNAT"), opt("to-destination", "172.17.0.9"))))
	np, _ := r.applyPrerouting(pkt("8.8.8.8", "10.0.0.5", 80), &NATInfo{})
	if np.Dst.String() != "172.17.0.9" || *np.Dport != 80 {
		t.Fatalf("pkt=%+v", np)
	}
}

func TestPrerouting_Redirect(t *testing.T) {
	r, _ := natRunner(baseChain("ip", "nat", "PREROUTING", "prerouting", -100, "accept",
		rule(1, "nat", target("REDIRECT"), proto("tcp"), dport(80, 80), opt("to-ports", "3128"))))
	nat := &NATInfo{}
	np, _ := r.applyPrerouting(pkt("8.8.8.8", "10.0.0.5", 80), nat)
	if np.Dst.String() != "10.0.0.5" || *np.Dport != 3128 || r.steps[0].Action != "redirect" {
		t.Fatalf("pkt=%+v steps=%+v", np, r.steps)
	}
}

func TestPrerouting_DnatUnparsableTarget_Partial(t *testing.T) {
	r, _ := natRunner(baseChain("ip", "nat", "PREROUTING", "prerouting", -100, "accept",
		rule(1, "nat", target("DNAT"), opt("to-destination", "not-an-ip"))))
	orig := pkt("8.8.8.8", "10.0.0.5", 80)
	np, _ := r.applyPrerouting(orig, &NATInfo{})
	if np.Dst != orig.Dst || !r.reasons["dnat_target_unparsable"] {
		t.Fatalf("pkt=%+v reasons=%v", np, r.reasons)
	}
}

func TestDnatToOtherHost_ForwardNotInput(t *testing.T) {
	r, in := natRunner(baseChain("ip", "nat", "PREROUTING", "prerouting", -100, "accept",
		rule(1, "nat", target("DNAT"), opt("to-destination", "192.0.2.50:80"))))
	np, _ := r.applyPrerouting(pkt("8.8.8.8", "10.0.0.5", 80), &NATInfo{})
	if d := direction(np, localAddrs(in)); d != "forward" {
		t.Fatalf("sau DNAT sang IP ngoài phải đi forward, got %s", d)
	}
}

func TestPostrouting_MasqueradeRecordedOnly(t *testing.T) {
	r, _ := natRunner(baseChain("ip", "nat", "POSTROUTING", "postrouting", 100, "accept",
		rule(1, "nat", target("MASQUERADE"))))
	nat := &NATInfo{}
	p := pkt("172.17.0.2", "8.8.8.8", 443)
	if err := r.recordPostrouting(p, nat); err != nil {
		t.Fatal(err)
	}
	if nat.Snat != "MASQUERADE" || r.verdict != "accept" {
		t.Fatalf("nat=%+v verdict=%s", nat, r.verdict)
	}
	if r.pkt.Dst != netip.MustParseAddr("8.8.8.8") {
		t.Fatal("gói không được đổi")
	}
}

func TestPostrouting_SnatToSource(t *testing.T) {
	r, _ := natRunner(baseChain("ip", "nat", "POSTROUTING", "postrouting", 100, "accept",
		rule(1, "nat", target("SNAT"), opt("to-source", "203.0.113.5"))))
	nat := &NATInfo{}
	_ = r.recordPostrouting(pkt("172.17.0.2", "8.8.8.8", 443), nat)
	if nat.Snat != "203.0.113.5" {
		t.Fatalf("nat=%+v", nat)
	}
}
