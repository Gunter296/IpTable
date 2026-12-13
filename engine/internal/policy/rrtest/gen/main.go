// Command gen sinh fixture engine-input theo nhóm policy (rr, ch, ops, ex, ct, ag; cờ -group).
// Mọi địa chỉ nằm trong dải TEST-NET (RFC 5737); không dùng dữ liệu thật.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"itablev2/engine/internal/model"
	. "itablev2/engine/internal/policy/rrtest"
)

// defaultServer là IP server của nhóm rr (mỗi nhóm khác dùng IP riêng để golden không đụng nhau).
const defaultServer = "192.0.2.10"

// fixture là một ca: tên file, IP server, trạng thái section ruleset ip và các chain theo family.
type fixture struct {
	name   string
	server string
	status string
	chains []ChainSpec
	ip6    []ChainSpec
	nft    []ChainSpec
	opts   []CtxOpt
}

// groups ánh xạ tên nhóm tới hàm sinh danh sách ca.
var groups = map[string]func() []fixture{
	"rr": rrFixtures, "ch": chFixtures, "ops": opsFixtures, "ex": exFixtures, "ct": ctFixtures, "ag": agFixtures,
}

// emptyCtx là context rỗng hợp lệ theo engine-input schema.
func emptyCtx() model.Context {
	return model.Context{Interfaces: []model.Interface{}, Routes: []model.Route{}, IPRules: []model.IPRule{},
		Listens: []model.Listen{}, DockerPublish: []model.DockerPublish{}, Capture: []model.Capture{}, Processes: []model.Process{}}
}

// build dựng EngineInput cho một ca.
func build(f fixture) model.EngineInput {
	one, ts := 1, "2026-12-09T00:00:00Z"
	server := f.server
	if server == "" {
		server = defaultServer
	}
	in := model.EngineInput{
		SchemaVersion: "engine-input/1.1",
		Server:        model.Server{IP: server},
		Snapshot:      model.Snapshot{SnapshotID: &one, CollectedAt: ts, RulesetVersionID: &one},
		PolicyConfig:  model.PolicyConfigRef{Version: "1.1", SHA256: "0000000000000000000000000000000000000000000000000000000000000000"},
		SectionStatus: map[string]string{"RULESET_RUNTIME_ip": statusOr(f.status)},
		Rulesets:      []model.Ruleset{}, PersistentRulesets: []model.Ruleset{},
		Context: emptyCtx(), Derived: map[string]any{"k8s_node_ranges": nil},
	}
	addRulesets(&in, f)
	With(&in, f.opts...)
	return in
}

// statusOr trả trạng thái section, mặc định "ok".
func statusOr(s string) string {
	if s == "" {
		return "ok"
	}
	return s
}

// addRulesets gắn ruleset ip, ip6 và nft của ca vào input (ip6/nft có chain thì ghi section ok).
func addRulesets(in *model.EngineInput, f fixture) {
	if len(f.chains) > 0 {
		in.Rulesets = append(in.Rulesets, RSFor(in.Server.IP, "ip", f.chains...)...)
	}
	if len(f.ip6) > 0 {
		in.Rulesets = append(in.Rulesets, RSFor(in.Server.IP, "ip6", f.ip6...)...)
		in.SectionStatus["RULESET_RUNTIME_ip6"] = "ok"
	}
	if len(f.nft) > 0 {
		in.Rulesets = append(in.Rulesets, RSNft(in.Server.IP, f.nft...)...)
		in.SectionStatus["RULESET_RUNTIME_ip6"] = "ok"
	}
}

// render trả JSON thụt lề (kết thúc bằng xuống dòng) của một ca.
func render(f fixture) ([]byte, error) {
	b, err := json.MarshalIndent(build(f), "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// groupNames trả tên nhóm theo thứ tự chữ cái.
func groupNames() []string {
	names := make([]string, 0, len(groups))
	for n := range groups {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// fixturesFor trả các ca của nhóm ("all" = mọi nhóm).
func fixturesFor(group string) ([]fixture, error) {
	if group == "all" {
		var out []fixture
		for _, n := range groupNames() {
			out = append(out, groups[n]()...)
		}
		return out, nil
	}
	g, ok := groups[group]
	if !ok {
		return nil, fmt.Errorf("nhóm lạ %q (có %v hoặc all)", group, groupNames())
	}
	return g(), nil
}

// generate ghi fixture của nhóm vào thư mục out.
func generate(group, out string) error {
	fs, err := fixturesFor(group)
	if err != nil {
		return err
	}
	for _, f := range fs {
		b, err := render(f)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(out, f.name+".json"), b, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// main đọc cờ và sinh fixture.
func main() {
	out := flag.String("out", "", "thư mục ghi fixture")
	group := flag.String("group", "all", "nhóm fixture: rr, ch, ops, ex, ct, ag hoặc all")
	flag.Parse()
	if *out == "" {
		fmt.Fprintln(os.Stderr, "thiếu -out")
		os.Exit(2)
	}
	if err := generate(*group, *out); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
