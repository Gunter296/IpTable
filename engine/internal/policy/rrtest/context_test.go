package rrtest

import (
	"testing"

	"itablev2/engine/internal/model"
)

// TestWith_ContextFields: mỗi CtxOpt ghi đúng trường của EngineInput.
func TestWith_ContextFields(t *testing.T) {
	in := model.EngineInput{SectionStatus: map[string]string{}}
	one := 1
	dev := "eth0"
	With(&in,
		Routes(model.Route{Family: "ip", Table: "main", Dev: &dev}),
		IPRules(model.IPRule{Family: "ip", Priority: 100}),
		Listens(model.Listen{Proto: "tcp", BindAddr: "*", Port: 22}),
		Interfaces(model.Interface{Name: "eth0"}),
		Sysctl(model.Sysctl{IPForward: &one}),
		Processes("/usr/bin/kubelet"),
		Capture("ip", "filter", 10, 7),
		Persistent("ok", User("filter", "X")),
		Status("SYSCTL", "ok"),
		Publish(model.DockerPublish{HostPort: &one}),
	)
	c := in.Context
	if len(c.Routes) != 1 || len(c.IPRules) != 1 || len(c.Listens) != 1 || len(c.Interfaces) != 1 || *c.Sysctl.IPForward != 1 ||
		len(c.Processes) != 1 || c.Processes[0].Exe != "/usr/bin/kubelet" || len(c.DockerPublish) != 1 {
		t.Fatalf("context sai: %+v", c)
	}
	if len(c.Capture) != 1 || *c.Capture[0].ExpectedRules != 10 || *c.Capture[0].CapturedRules != 7 {
		t.Fatalf("capture sai: %+v", c.Capture)
	}
	if in.SectionStatus["PERSISTENT_IPTABLES"] != "ok" || in.SectionStatus["SYSCTL"] != "ok" || len(in.PersistentRulesets) != 1 {
		t.Fatalf("section/persistent sai: %v", in.SectionStatus)
	}
	if in.PersistentRulesets[0].Source.Origin != "persistent" || in.PersistentRulesets[0].Chains[0].Family != "ip" {
		t.Fatalf("persistent ruleset sai: %+v", in.PersistentRulesets[0].Source)
	}
}
