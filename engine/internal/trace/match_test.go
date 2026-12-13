package trace

import "testing"

// check so kết quả matchRule với kỳ vọng.
func check(t *testing.T, name string, r func() (Tri, string), want Tri) {
	t.Helper()
	if got, _ := r(); got != want {
		t.Errorf("%s: got %v want %v", name, got, want)
	}
}

func TestMatch_SrcInCidr(t *testing.T) {
	r := rule(1, "accept", src("10.0.0.0/8"))
	h := hookCtx{Hook: "input"}
	check(t, "in", func() (Tri, string) { return matchRule(&r, pkt("10.1.2.3", "10.0.0.5", 22), h) }, Yes)
	check(t, "out", func() (Tri, string) { return matchRule(&r, pkt("11.0.0.1", "10.0.0.5", 22), h) }, No)
}

func TestMatch_SrcNeg(t *testing.T) {
	r := rule(1, "drop", src("10.0.0.0/8"), srcNeg())
	h := hookCtx{Hook: "input"}
	check(t, "in", func() (Tri, string) { return matchRule(&r, pkt("10.1.2.3", "10.0.0.5", 22), h) }, No)
	check(t, "out", func() (Tri, string) { return matchRule(&r, pkt("8.8.8.8", "10.0.0.5", 22), h) }, Yes)
}

func TestMatch_NilSrcMatchesAll(t *testing.T) {
	r := rule(1, "accept")
	check(t, "all", func() (Tri, string) { return matchRule(&r, pkt("8.8.8.8", "10.0.0.5", 22), hookCtx{Hook: "input"}) }, Yes)
}

func TestMatch_ProtoMismatch_No(t *testing.T) {
	r := rule(1, "accept", proto("udp"))
	check(t, "proto", func() (Tri, string) { return matchRule(&r, pkt("8.8.8.8", "10.0.0.5", 22), hookCtx{Hook: "input"}) }, No)
}

func TestMatch_DportRange(t *testing.T) {
	r := rule(1, "accept", proto("tcp"), dport(22, 22))
	h := hookCtx{Hook: "input"}
	check(t, "22", func() (Tri, string) { return matchRule(&r, pkt("8.8.8.8", "10.0.0.5", 22), h) }, Yes)
	check(t, "23", func() (Tri, string) { return matchRule(&r, pkt("8.8.8.8", "10.0.0.5", 23), h) }, No)
}

func TestMatch_IcmpVsDport_No(t *testing.T) {
	r := rule(1, "accept", dport(22, 22))
	p := pkt("8.8.8.8", "10.0.0.5", 0)
	p.Proto, p.Dport = "icmp", nil
	check(t, "icmp", func() (Tri, string) { return matchRule(&r, p, hookCtx{Hook: "input"}) }, No)
}

func TestMatch_AnyPort_Unknown(t *testing.T) {
	r := rule(1, "accept", anyPort(22))
	got, reason := matchRule(&r, pkt("8.8.8.8", "10.0.0.5", 80), hookCtx{Hook: "input"})
	if got != Unknown || reason != "any_port" {
		t.Fatalf("got %v %q", got, reason)
	}
}

func TestMatch_InIfWildcard(t *testing.T) {
	r := rule(1, "accept", inIf("eth+"))
	h := hookCtx{Hook: "input"}
	p := pkt("8.8.8.8", "10.0.0.5", 22)
	p.InIf = "eth0"
	check(t, "eth0", func() (Tri, string) { return matchRule(&r, p, h) }, Yes)
	p.InIf = "lo"
	check(t, "lo", func() (Tri, string) { return matchRule(&r, p, h) }, No)
}

func TestMatch_InIfPacketEmpty_Unknown(t *testing.T) {
	r := rule(1, "accept", inIf("eth0"))
	got, reason := matchRule(&r, pkt("8.8.8.8", "10.0.0.5", 22), hookCtx{Hook: "input"})
	if got != Unknown || reason != "in_if_unknown" {
		t.Fatalf("got %v %q", got, reason)
	}
	// không có điều kiện in_if thì gói không có InIf vẫn khớp, kể cả khi src_neg.
	r2 := rule(1, "accept", src("10.0.0.0/8"), srcNeg())
	check(t, "neg", func() (Tri, string) { return matchRule(&r2, pkt("8.8.8.8", "10.0.0.5", 22), hookCtx{Hook: "input"}) }, Yes)
}

func TestMatch_OutIfUnknownInForward(t *testing.T) {
	r := rule(1, "accept", outIf("docker0"))
	got, reason := matchRule(&r, pkt("8.8.8.8", "172.17.0.2", 80), hookCtx{Hook: "forward"})
	if got != Unknown || reason != "out_if_unknown" {
		t.Fatalf("got %v %q", got, reason)
	}
}

func TestMatch_StateEstablishedOnly_No(t *testing.T) {
	r := rule(1, "accept", states("ESTABLISHED", "RELATED"))
	check(t, "est", func() (Tri, string) { return matchRule(&r, pkt("8.8.8.8", "10.0.0.5", 22), hookCtx{Hook: "input"}) }, No)
}

func TestMatch_StateContainsNew_Yes(t *testing.T) {
	r := rule(1, "accept", states("NEW", "ESTABLISHED"))
	check(t, "new", func() (Tri, string) { return matchRule(&r, pkt("8.8.8.8", "10.0.0.5", 22), hookCtx{Hook: "input"}) }, Yes)
}

func TestMatch_Unmodeled_Unknown(t *testing.T) {
	r := rule(1, "accept", unmodeled())
	got, reason := matchRule(&r, pkt("8.8.8.8", "10.0.0.5", 22), hookCtx{Hook: "input"})
	if got != Unknown || reason != "unmodeled" {
		t.Fatalf("got %v %q", got, reason)
	}
}

func TestMatch_OverApprox_Unknown(t *testing.T) {
	r := rule(1, "accept", overApprox())
	got, reason := matchRule(&r, pkt("8.8.8.8", "10.0.0.5", 22), hookCtx{Hook: "input"})
	if got != Unknown || reason != "over_approx" {
		t.Fatalf("got %v %q", got, reason)
	}
}

func TestMatch_NoBeatsUnknown(t *testing.T) {
	r := rule(1, "accept", proto("udp"), unmodeled())
	check(t, "no", func() (Tri, string) { return matchRule(&r, pkt("8.8.8.8", "10.0.0.5", 22), hookCtx{Hook: "input"}) }, No)
}

func TestMatch_EmptySrcList_No(t *testing.T) {
	r := rule(1, "accept")
	r.Match.Src = []string{}
	check(t, "empty", func() (Tri, string) { return matchRule(&r, pkt("8.8.8.8", "10.0.0.5", 22), hookCtx{Hook: "input"}) }, No)
}
