package adapter

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	minimalPath = "../../../testdata/engine-input/minimal.json"
	schemaPath  = "../../../schemas/engine-input.v1.schema.json"
)

// mutate đọc minimal.json, áp fn lên map JSON và ghi ra file tạm, trả đường dẫn.
func mutate(t *testing.T, fn func(m map[string]any)) string {
	t.Helper()
	b, err := os.ReadFile(minimalPath)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	fn(m)
	out, _ := json.Marshal(m)
	p := filepath.Join(t.TempDir(), "in.json")
	if err := os.WriteFile(p, out, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestJsonAdapter_LoadsMinimal(t *testing.T) {
	in, err := NewJsonInputAdapter(minimalPath, schemaPath).Load()
	if err != nil {
		t.Fatal(err)
	}
	if in.Server.IP != "10.0.0.5" || len(in.Rulesets) != 1 {
		t.Fatalf("unexpected input: %+v", in.Server)
	}
	if in.Rulesets[0].Chains[0].Rules[0].Match.Src != nil {
		t.Fatal("src phải là nil (tất cả)")
	}
}

func TestJsonAdapter_RejectsWrongVersion(t *testing.T) {
	p := mutate(t, func(m map[string]any) { m["schema_version"] = "engine-input/2.0" })
	_, err := NewJsonInputAdapter(p, schemaPath).Load()
	if err == nil || !strings.Contains(err.Error(), "schema_version") {
		t.Fatalf("want schema_version error, got %v", err)
	}
	for _, v := range []string{"engine-input/1.0", "engine-input/1.1"} {
		p := mutate(t, func(m map[string]any) { m["schema_version"] = v })
		if _, err := NewJsonInputAdapter(p, schemaPath).Load(); err != nil {
			t.Fatalf("%s phải nạp được: %v", v, err)
		}
	}
}

func TestJsonAdapter_RejectsSchemaViolation(t *testing.T) {
	p := mutate(t, func(m map[string]any) { delete(m, "context") })
	if _, err := NewJsonInputAdapter(p, schemaPath).Load(); err == nil {
		t.Fatal("thiếu context phải lỗi")
	}
}

func TestJsonAdapter_Accepts10WithoutBridgeNf(t *testing.T) {
	p := mutate(t, func(m map[string]any) {
		m["schema_version"] = "engine-input/1.0"
		s := m["context"].(map[string]any)["sysctl"].(map[string]any)
		delete(s, "bridge_nf_call_iptables")
		delete(s, "bridge_nf_call_ip6tables")
	})
	in, err := NewJsonInputAdapter(p, schemaPath).Load()
	if err != nil {
		t.Fatal(err)
	}
	if in.Context.Sysctl.BridgeNfCallIptables != nil || in.Context.Sysctl.BridgeNfCallIp6tables != nil {
		t.Fatal("hai trường bridge_nf_call_* phải nil")
	}
}
