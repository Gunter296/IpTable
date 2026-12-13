package trace

import (
	"context"
	"testing"
	"time"

	"itablev2/engine/internal/adapter"
	"itablev2/engine/internal/canon"
	"itablev2/engine/internal/model"
)

const (
	chainsFixture = "../../../testdata/engine-input/trace-chains.json"
	inSchema      = "../../../schemas/engine-input.v1.schema.json"
)

// loadFixture nạp trace-chains.json.
func loadFixture(t *testing.T) model.EngineInput {
	t.Helper()
	in, err := adapter.NewJsonInputAdapter(chainsFixture, inSchema).Load()
	if err != nil {
		t.Fatal(err)
	}
	return in
}

func TestTrace_AcceptSSH_Full(t *testing.T) {
	res, err := Trace(context.Background(), loadFixture(t), pkt("8.8.8.8", "10.0.0.5", 22))
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != "accept" || res.Confidence != "full" || len(res.Reasons) != 0 || res.NAT != nil {
		t.Fatalf("%+v", res)
	}
	if len(res.Steps) != 1 || res.Steps[0].Action != "accept" || res.Steps[0].Hook != "input" {
		t.Fatalf("steps %+v", res.Steps)
	}
}

func TestTrace_DropByEarlierRule(t *testing.T) {
	res, _ := Trace(context.Background(), loadFixture(t), pkt("198.51.100.9", "10.0.0.5", 22))
	if res.Verdict != "drop" || res.Steps[len(res.Steps)-1].Action != "drop" {
		t.Fatalf("%+v", res)
	}
	for _, s := range res.Steps {
		if s.Action == "accept" {
			t.Fatal("không được có ACCEPT")
		}
	}
}

func TestTrace_JumpReturnPath(t *testing.T) {
	res, _ := Trace(context.Background(), loadFixture(t), pkt("192.0.2.10", "10.0.0.5", 8080))
	if res.Verdict != "accept" || len(res.Steps) != 2 || res.Steps[0].Action != "jump" || res.Steps[1].Chain != "USER" {
		t.Fatalf("%+v", res)
	}
}

func TestTrace_PolicyDrop(t *testing.T) {
	res, _ := Trace(context.Background(), loadFixture(t), pkt("8.8.8.8", "10.0.0.5", 9999))
	if res.Verdict != "drop" || res.Steps[len(res.Steps)-1].Action != "policy" {
		t.Fatalf("%+v", res)
	}
}

func TestTrace_DNAT_ForwardToContainer(t *testing.T) {
	res, err := Trace(context.Background(), loadFixture(t), pkt("8.8.8.8", "10.0.0.5", 8081))
	if err != nil {
		t.Fatal(err)
	}
	if res.Verdict != "accept" || res.NAT == nil || res.NAT.DnatTo != "172.17.0.2:80" {
		t.Fatalf("%+v", res)
	}
	hooks := map[string]bool{}
	for _, s := range res.Steps {
		hooks[s.Hook] = true
	}
	if !hooks["forward"] || hooks["input"] {
		t.Fatalf("sau DNAT sang IP ngoài phải đi forward, không phải input: %+v", res.Steps)
	}
}

func TestTrace_Forward_IpForwardUnknown_Partial(t *testing.T) {
	in := loadFixture(t)
	in.Context.Sysctl.IPForward = nil
	res, _ := Trace(context.Background(), in, pkt("8.8.8.8", "172.17.0.2", 80))
	if res.Verdict != "accept" || res.Confidence != "partial" || !has(res.Reasons, "ip_forward_unknown") {
		t.Fatalf("%+v", res)
	}
}

func TestTrace_Forward_IpForwardZero_Drop(t *testing.T) {
	in := loadFixture(t)
	zero := 0
	in.Context.Sysctl.IPForward = &zero
	res, _ := Trace(context.Background(), in, pkt("8.8.8.8", "172.17.0.2", 80))
	if res.Verdict != "drop" || !has(res.Reasons, "ip_forward_disabled") || res.Steps[len(res.Steps)-1].Action != "policy" {
		t.Fatalf("%+v", res)
	}
}

func TestTrace_RulesetUnavailable_Unknown(t *testing.T) {
	in := loadFixture(t)
	in.SectionStatus["RULESET_RUNTIME_ip"] = "truncated"
	res, err := Trace(context.Background(), in, pkt("8.8.8.8", "10.0.0.5", 22))
	if err != nil || res.Verdict != "unknown" || res.Confidence != "partial" || !has(res.Reasons, "ruleset_unavailable") {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestTrace_FamilyMismatch(t *testing.T) {
	p := pkt("8.8.8.8", "10.0.0.5", 22)
	p.Src = mustAddr("2001:db8::1")
	if _, err := Trace(context.Background(), loadFixture(t), p); err != ErrFamilyMismatch {
		t.Fatalf("err=%v", err)
	}
}

func TestTrace_CaptureIncomplete_Partial(t *testing.T) {
	in := loadFixture(t)
	n := 2
	in.Context.Capture[0].CapturedRules = &n
	res, _ := Trace(context.Background(), in, pkt("8.8.8.8", "10.0.0.5", 22))
	if res.Confidence != "partial" || !has(res.Reasons, "capture_incomplete:ip/filter") {
		t.Fatalf("%+v", res)
	}
}

func TestTrace_UnmodeledMatch_Partial(t *testing.T) {
	in := loadFixture(t)
	r := &in.Rulesets[0].Chains[1].Rules[0] // rule DROP đầu INPUT
	r.Match.UnmodeledMatches = []string{"-m string"}
	res, _ := Trace(context.Background(), in, pkt("198.51.100.9", "10.0.0.5", 9999))
	if res.Confidence != "partial" || !has(res.Reasons, "unmodeled") || !has(res.Reasons, "rule:"+r.Fingerprint) {
		t.Fatalf("%+v", res)
	}
}

func TestTrace_PureNoMutation(t *testing.T) {
	in := loadFixture(t)
	before, _ := canon.Marshal(in)
	_, _ = Trace(context.Background(), in, pkt("8.8.8.8", "10.0.0.5", 8081))
	after, _ := canon.Marshal(in)
	if string(before) != string(after) {
		t.Fatal("Trace đã đổi input")
	}
}

func TestTrace_InetBothFamilies(t *testing.T) {
	h, p, pol := "input", 0, "accept"
	inet := model.Chain{Family: "inet", Table: "filter", Name: "input", Builtin: true, Hook: &h, Priority: &p, Policy: &pol,
		OriginTag: "user", Rules: []model.Rule{rule(1, "drop", proto("tcp"), dport(22, 22))}}
	in := input(inet)
	for _, c := range [][2]string{{"8.8.8.8", "10.0.0.5"}, {"2001:db8::9", "2001:db8::5"}} {
		res, err := Trace(context.Background(), in, pkt(c[0], c[1], 22))
		if err != nil || res.Verdict != "drop" {
			t.Fatalf("%v: %+v %v", c, res, err)
		}
	}
}

func TestTrace_ContextDeadline(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancel()
	time.Sleep(2 * time.Millisecond)
	if _, err := Trace(ctx, loadFixture(t), pkt("8.8.8.8", "10.0.0.5", 22)); err != context.DeadlineExceeded {
		t.Fatalf("err=%v", err)
	}
}

// has cho biết danh sách chứa chuỗi.
func has(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
