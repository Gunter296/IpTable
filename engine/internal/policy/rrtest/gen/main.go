// Command gen sinh 14 fixture rr-NN-*.json của nhóm policy quan hệ rule (spec mục 11).
// Mọi địa chỉ nằm trong dải TEST-NET (RFC 5737); không dùng dữ liệu thật.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"itablev2/engine/internal/model"
	. "itablev2/engine/internal/policy/rrtest"
)

// Các dải TEST-NET dùng trong fixture.
const (
	netA = "192.0.2.0/24"
	netB = "198.51.100.0/24"
	netC = "203.0.113.0/24"
)

// fixture là một ca: tên file, trạng thái section ruleset và chain.
type fixture struct {
	name   string
	status string
	chains []ChainSpec
}

// in dựng chain INPUT policy accept.
func in(rules ...RuleSpec) ChainSpec { return Base("filter", "INPUT", "input", 0, "accept", rules...) }

// fixtures liệt kê 14 ca theo spec mục 11.
func fixtures() []fixture {
	ok := "ok"
	return []fixture{
		{"rr-01-accept-shadowed-by-drop", ok, []ChainSpec{in(R("drop", Src(netA)), R("accept", Src("192.0.2.64/26"), Proto("tcp"), Dport(22, 22)))}},
		{"rr-02-drop-shadowed-by-accept", ok, []ChainSpec{in(R("accept", Src(netA)), R("drop", Src("192.0.2.64/26")))}},
		{"rr-03-accept-redundant-by-accept", ok, []ChainSpec{in(R("accept", Src(netA)), R("accept", Src("192.0.2.64/26")))}},
		{"rr-04-dead-after-drop", ok, []ChainSpec{in(R("drop"), R("accept", Proto("tcp"), Dport(80, 80))),
			Base("filter", "FORWARD", "forward", 0, "accept", R("drop", InIf("eth9")), R("accept", Proto("tcp"), Dport(80, 80)))}},
		{"rr-05-unreached-chains", ok, []ChainSpec{
			Base("filter", "INPUT", "input", 0, "drop", R("accept", Proto("tcp"), Dport(22, 22)), R("drop"), R("jump", Target("TAIL"))),
			User("filter", "ORPHAN", R("accept", Src(netA)), R("drop")),
			User("filter", "STEP1", R("jump", Target("STEP2"))),
			User("filter", "STEP2", R("accept", Src(netB)), R("drop", Src(netC))),
			User("filter", "TAIL", R("accept", Src(netA)))}},
		{"rr-06-cumulative-via-jump", ok, []ChainSpec{in(R("drop", Src(netA)), R("jump", Target("CHILD"))),
			User("filter", "CHILD", R("accept", Src(netA)))}},
		{"rr-07-two-paths-one-covered", ok, []ChainSpec{
			in(R("drop", Src(netA)), R("jump", Src(netA), Target("CHILD"))),
			Base("filter", "OUTPUT", "output", 0, "accept", R("jump", Target("CHILD"))),
			User("filter", "CHILD", R("accept", Src(netA)))}},
		{"rr-08-return-partial", ok, []ChainSpec{in(R("jump", Target("USR"))),
			User("filter", "USR", R("return", Src("192.0.2.0/25")), R("drop", Src("192.0.2.128/25")), R("accept", Src(netA)))}},
		{"rr-09-over-approx", ok, []ChainSpec{in(R("drop", Src(netA), OverApprox()), R("accept", Src(netA)),
			R("accept", Src(netB)), R("accept", Src(netB), OverApprox()))}},
		{"rr-10-side-condition-not-covering", ok, []ChainSpec{in(R("drop", Src(netA), InIf("eth0")), R("accept", Src(netA)))}},
		{"rr-11-greedy-cover-set", ok, []ChainSpec{in(R("drop", Src("192.0.2.0/25")), R("accept", Src(netB)),
			R("drop", Src("192.0.2.128/25")), R("accept", Src(netA)))}},
		{"rr-12-unreachable-by-jump", ok, []ChainSpec{in(R("jump", Src(netA), Target("USR"))),
			User("filter", "USR", R("accept", Src(netB)))}},
		{"rr-13-key-stable-on-insert", ok, []ChainSpec{in(R("accept", Src(netC)), R("drop", Src(netA)),
			R("accept", Src("192.0.2.64/26"), Proto("tcp"), Dport(22, 22)))}},
		{"rr-14-truncated", "truncated", []ChainSpec{in(R("drop"), R("accept"))}},
	}
}

// emptyCtx là context rỗng hợp lệ theo engine-input schema.
func emptyCtx() model.Context {
	return model.Context{Interfaces: []model.Interface{}, Routes: []model.Route{}, IPRules: []model.IPRule{},
		Listens: []model.Listen{}, DockerPublish: []model.DockerPublish{}, Capture: []model.Capture{}, Processes: []model.Process{}}
}

// build dựng EngineInput cho một ca.
func build(f fixture) model.EngineInput {
	one, ts := 1, "2026-12-09T00:00:00Z"
	return model.EngineInput{
		SchemaVersion: "engine-input/1.1",
		Server:        model.Server{IP: "192.0.2.10"},
		Snapshot:      model.Snapshot{SnapshotID: &one, CollectedAt: ts, RulesetVersionID: &one},
		PolicyConfig:  model.PolicyConfigRef{Version: "1.1", SHA256: "0000000000000000000000000000000000000000000000000000000000000000"},
		SectionStatus: map[string]string{"RULESET_RUNTIME_ip": f.status},
		Rulesets:      RS("ip", f.chains...), PersistentRulesets: []model.Ruleset{},
		Context: emptyCtx(), Derived: map[string]any{"k8s_node_ranges": nil},
	}
}

// main ghi từng fixture vào thư mục -out.
func main() {
	out := flag.String("out", "", "thư mục ghi rr-*.json")
	flag.Parse()
	if *out == "" {
		fmt.Fprintln(os.Stderr, "thiếu -out")
		os.Exit(2)
	}
	for _, f := range fixtures() {
		b, err := json.MarshalIndent(build(f), "", "  ")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		if err := os.WriteFile(filepath.Join(*out, f.name+".json"), append(b, '\n'), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
}
