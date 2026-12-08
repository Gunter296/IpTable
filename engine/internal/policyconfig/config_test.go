package policyconfig

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"itablev2/engine/internal/canon"
)

const schemaPath = "../../../schemas/policy-config.v1.schema.json"

// writeYAML ghi nội dung YAML ra file tạm và trả đường dẫn.
func writeYAML(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "p.yaml")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoad_Defaults(t *testing.T) {
	c, err := Load(writeYAML(t, "version: \"1.0\"\n"), schemaPath)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Enabled("PUB-MGMT") || c.Enabled("STALE") || c.Enabled("K8S-CONTROL-PLANE") {
		t.Fatal("mặc định sai")
	}
}

func TestLoad_RealConfigFile(t *testing.T) {
	c, err := Load("../../../config/policy.v1.yaml", schemaPath)
	if err != nil {
		t.Fatal(err)
	}
	if !c.IsSensitive("tcp", 5905) || c.Enabled("STALE") || c.Policies["DRIFT"].Severity != "low" {
		t.Fatal("policy.v1.yaml nạp sai")
	}
}

func TestLoad_UnknownBlock(t *testing.T) {
	if _, err := Load(writeYAML(t, "version: \"1.0\"\nfoo: 1\n"), schemaPath); err == nil {
		t.Fatal("khối lạ phải lỗi")
	}
}

func TestLoad_PrivateRangesRejected(t *testing.T) {
	if _, err := Load(writeYAML(t, "version: \"1.0\"\nprivate_ranges: [\"10.0.0.0/8\"]\n"), schemaPath); err == nil {
		t.Fatal("private_ranges phải bị từ chối (D-133)")
	}
}

func TestIsSensitive(t *testing.T) {
	y := "version: \"1.0\"\nsensitive_ports:\n  tcp: [[22,22],[5900,5910]]\n  udp: [[161,162]]\n"
	c, err := Load(writeYAML(t, y), schemaPath)
	if err != nil {
		t.Fatal(err)
	}
	if !c.IsSensitive("tcp", 22) || c.IsSensitive("tcp", 80) || !c.IsSensitive("udp", 161) || !c.IsSensitive("tcp", 5905) {
		t.Fatal("IsSensitive sai")
	}
}

func TestSHA256_ChangesWithContent(t *testing.T) {
	a, _ := Load(writeYAML(t, "version: \"1.0\"\nsensitive_ports:\n  tcp: [[22,22]]\n"), schemaPath)
	b, _ := Load(writeYAML(t, "version: \"1.0\"\nsensitive_ports:\n  tcp: [[23,23]]\n"), schemaPath)
	if a.SHA256 == b.SHA256 {
		t.Fatal("đổi port phải đổi sha256")
	}
}

func TestSHA256_IgnoresFormatting(t *testing.T) {
	a, _ := Load(writeYAML(t, "version: \"1.0\"\nsensitive_ports:\n  tcp: [[22,22]]\n"), schemaPath)
	b, err := Load(writeYAML(t, "# ghi chú\nsensitive_ports:\n  tcp:\n    - [22, 22] # ssh\nversion: \"1.0\"\n"), schemaPath)
	if err != nil || a.SHA256 != b.SHA256 {
		t.Fatalf("định dạng không được đổi sha256: %v", err)
	}
}

func TestSHA256_YamlEqualsJson(t *testing.T) {
	y, _ := Load(writeYAML(t, "version: \"1.0\"\nsensitive_ports:\n  tcp: [[22,22]]\n"), schemaPath)
	j, err := Validate([]byte(`{"sensitive_ports":{"tcp":[[22,22]]},"version":"1.0"}`), schemaPath)
	if err != nil || y.SHA256 != j.SHA256 {
		t.Fatalf("YAML và JSON phải cùng sha256: %v", err)
	}
}

func TestSHA256_IsCanonicalOfBody(t *testing.T) {
	body := `{"version":"1.0","sensitive_ports":{"tcp":[[22,22]]}}`
	c, err := Validate([]byte(body), schemaPath)
	if err != nil {
		t.Fatal(err)
	}
	var v any
	_ = json.Unmarshal([]byte(body), &v)
	cb, _ := canon.Marshal(v)
	sum := sha256.Sum256(cb)
	if c.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatal("sha256 không phải canonical của body")
	}
}

func TestValidate_SchemaViolation(t *testing.T) {
	_, err := Validate([]byte(`{"version":"1.0","policies":{"PUB-MGMT":{"severity":"x"}}}`), schemaPath)
	if err == nil {
		t.Fatal("severity sai phải lỗi")
	}
}

func TestValidate_NotJson(t *testing.T) {
	if _, err := Validate([]byte("not json"), schemaPath); err == nil {
		t.Fatal("không phải JSON phải lỗi")
	}
}

func TestOrder_KnownBeforeUnknown(t *testing.T) {
	c, _ := Load(writeYAML(t, "version: \"1.0\"\n"), schemaPath)
	if !(c.Order("PUB-MGMT") < c.Order("DUPLICATE") && c.Order("DUPLICATE") < c.Order("ZZZ-FAKE")) {
		t.Fatal("thứ tự policy sai")
	}
}
