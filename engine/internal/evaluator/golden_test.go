package evaluator

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"itablev2/engine/internal/adapter"
	"itablev2/engine/internal/canon"
	"itablev2/engine/internal/model"
	"itablev2/engine/internal/policyconfig"
	"itablev2/engine/internal/schemas"
)

var update = flag.Bool("update", false, "ghi lại file golden (dùng: go test ./internal/evaluator -run Golden -update)")

const (
	inputDir     = "../../../testdata/engine-input"
	goldenDir    = "../../../testdata/golden"
	policyYAML   = "../../../config/policy.v1.yaml"
	inputSchema  = "../../../schemas/engine-input.v1.schema.json"
	resultSchema = "../../../schemas/engine-result.v1.schema.json"
	cfgSchemaGo  = "../../../schemas/policy-config.v1.schema.json"
)

// fixtures trả danh sách file engine-input.
func fixtures(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(inputDir, "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("không có fixture trong %s", inputDir)
	}
	return files
}

// runFixture nạp một fixture và chạy Evaluate.
func runFixture(t *testing.T, path string) model.EngineResult {
	t.Helper()
	in, err := adapter.NewJsonInputAdapter(path, inputSchema).Load()
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	cfg, err := policyconfig.Load(policyYAML, cfgSchemaGo)
	if err != nil {
		t.Fatal(err)
	}
	res, err := Evaluate(in, cfg, EngineVersion)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return res
}

// goldenPath trả đường dẫn golden của fixture.
func goldenPath(fixture string) string {
	name := strings.TrimSuffix(filepath.Base(fixture), ".json")
	return filepath.Join(goldenDir, name+".result.json")
}

// canonOf trả canonical JSON của giá trị.
func canonOf(t *testing.T, v any) []byte {
	t.Helper()
	b, err := canon.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// prettyCanon ghi canonical JSON dạng thụt lề cho dễ đọc khi review.
func prettyCanon(t *testing.T, v any) []byte {
	t.Helper()
	var buf bytes.Buffer
	if err := json.Indent(&buf, canonOf(t, v), "", "  "); err != nil {
		t.Fatal(err)
	}
	return append(buf.Bytes(), '\n')
}

func TestGolden(t *testing.T) {
	for _, f := range fixtures(t) {
		res := runFixture(t, f)
		gp := goldenPath(f)
		if *update || os.Getenv("ITABLE_UPDATE_GOLDEN") == "1" {
			if err := os.MkdirAll(goldenDir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(gp, prettyCanon(t, res), 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		raw, err := os.ReadFile(gp)
		if err != nil {
			t.Fatalf("thiếu golden %s: chạy `go test ./internal/evaluator -run Golden -update`", gp)
		}
		var want any
		if err := json.Unmarshal(raw, &want); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(canonOf(t, want), canonOf(t, res)) {
			t.Errorf("%s: kết quả khác golden %s (chạy lại với -update nếu thay đổi là chủ ý)", f, gp)
		}
	}
}

func TestResult_ValidatesSchema(t *testing.T) {
	sch, err := schemas.Compile(resultSchema)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fixtures(t) {
		res := runFixture(t, f)
		b, _ := json.Marshal(res)
		if err := schemas.ValidateBytes(sch, b); err != nil {
			t.Errorf("%s: kết quả sai schema: %v", f, err)
		}
	}
}

func TestGolden_Deterministic(t *testing.T) {
	for _, f := range fixtures(t) {
		a, b := canonOf(t, runFixture(t, f)), canonOf(t, runFixture(t, f))
		if !bytes.Equal(a, b) {
			t.Errorf("%s: hai lần chạy cho kết quả khác nhau", f)
		}
	}
}

// bigInput dựng input có n rule ACCEPT (một phần là DROP, một phần trùng) để đo hiệu năng.
func bigInput(n int) model.EngineInput {
	in := mkInput()
	rules := make([]model.Rule, 0, n)
	tcp := "tcp"
	for i := 1; i <= n; i++ {
		kind := "accept"
		if i%5 == 0 {
			kind = "drop"
		}
		r := mkRule(i, fmt.Sprintf("%016x", i%(n-342)), 1)
		r.Verdict.Kind = kind
		r.Match.Proto = &tcp
		r.Match.Src = []string{fmt.Sprintf("10.%d.%d.0/24", i/250%250, i%250)}
		r.Match.Dport = [][2]int{{1000 + i%2000, 1000 + i%2000}}
		rules = append(rules, r)
	}
	seen := map[string]int{}
	for i := range rules {
		seen[rules[i].Fingerprint]++
		rules[i].Occurrence = seen[rules[i].Fingerprint]
	}
	in.Rulesets[0].Chains[0].Rules = rules
	return in
}

func TestEvaluate_LargeRuleset(t *testing.T) {
	in := bigInput(5000)
	cfg := testCfg(t, `{"version":"1.0"}`)
	start := time.Now()
	res, err := Evaluate(in, cfg, EngineVersion)
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 2*time.Second*raceSlowdown {
		t.Fatalf("Evaluate %d rule mất %v (> 2s)", len(in.Rulesets[0].Chains[0].Rules), d)
	}
	if len(res.Findings) < 300 {
		t.Fatalf("kỳ vọng ≥ 300 DUPLICATE, có %d findings", len(res.Findings))
	}
}

// TestFixtures_PolicyShaParity kiểm sha256 do tools/build_engine_input.py ghi khớp công thức của Engine (D-217).
func TestFixtures_PolicyShaParity(t *testing.T) {
	checked := 0
	for _, f := range fixtures(t) {
		in, err := adapter.NewJsonInputAdapter(f, inputSchema).Load()
		if err != nil {
			t.Fatal(err)
		}
		if in.PolicyConfig.Body == nil {
			continue
		}
		body, _ := json.Marshal(in.PolicyConfig.Body)
		cfg, err := policyconfig.Validate(body, cfgSchemaGo)
		if err != nil {
			t.Fatal(err)
		}
		if cfg.SHA256 != in.PolicyConfig.SHA256 {
			t.Errorf("%s: sha256 fixture %s != Engine %s", f, in.PolicyConfig.SHA256, cfg.SHA256)
		}
		checked++
	}
	if checked == 0 {
		t.Fatal("không fixture nào có policy_config.body")
	}
}
