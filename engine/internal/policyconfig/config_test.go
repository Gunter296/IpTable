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

func TestSeverityFor_Object(t *testing.T) {
	c, err := Load(writeYAML(t, `version: "1.1"
policies:
  SHADOWED: {enabled: true, group: anomaly, origin_scope: user, severity: {blocked_rule_ineffective: high, allowed_rule_ineffective: medium}}
`), schemaPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.SeverityFor("SHADOWED", "blocked_rule_ineffective"); got != "high" {
		t.Fatalf("blocked = %q", got)
	}
	if got := c.SeverityFor("SHADOWED", "allowed_rule_ineffective"); got != "medium" {
		t.Fatalf("allowed = %q", got)
	}
}

func TestSeverityFor_StringFallback(t *testing.T) {
	c, err := Load(writeYAML(t, "version: \"1.1\"\npolicies:\n  REDUNDANT: {severity: low}\n"), schemaPath)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.SeverityFor("REDUNDANT", "x"); got != "low" {
		t.Fatalf("got %q", got)
	}
}

func TestSeverityFor_DefaultWhenUnconfigured(t *testing.T) {
	c, err := Load(writeYAML(t, "version: \"1.1\"\n"), schemaPath)
	if err != nil {
		t.Fatal(err)
	}
	if c.SeverityFor("SHADOWED", "blocked_rule_ineffective") != "high" ||
		c.SeverityFor("SHADOWED", "allowed_rule_ineffective") != "medium" ||
		c.SeverityFor("DEAD-AFTER-DROP", "") != "medium" || c.SeverityFor("REDUNDANT", "") != "low" {
		t.Fatal("mặc định sai")
	}
}

func TestGroup_Anomaly(t *testing.T) {
	c, err := Load("../../../config/policy.v1.yaml", schemaPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, code := range []string{"SHADOWED", "DEAD-AFTER-DROP", "REDUNDANT"} {
		if c.Group(code) != "anomaly" {
			t.Fatalf("%s group = %q", code, c.Group(code))
		}
	}
	if c.Version != "1.2" {
		t.Fatalf("version = %q", c.Version)
	}
}

func TestLoad_Version10StillAccepted(t *testing.T) {
	if _, err := Load(writeYAML(t, "version: \"1.0\"\n"), schemaPath); err != nil {
		t.Fatal(err)
	}
}

func TestLoad_Version12(t *testing.T) {
	c, err := Load("../../../config/policy.v1.yaml", schemaPath)
	if err != nil {
		t.Fatal(err)
	}
	if c.Version != "1.2" || c.Thresholds.PubWidePrefix != 28 || c.Thresholds.BroadPrefix != 24 ||
		c.Thresholds.BroadIPRange != 256 || c.Thresholds.MaxPortsPerSource != 2000 {
		t.Fatalf("config 1.2 sai: %+v", c.Thresholds)
	}
}

func TestVirtualIfaces_Default(t *testing.T) {
	c, err := Load(writeYAML(t, "version: \"1.0\"\n"), schemaPath)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"docker0", "br-*", "virbr*", "cni*", "cali*", "flannel*", "veth*"}
	if len(c.VirtualIfaces) != len(want) || c.VirtualIfaces[1] != "br-*" {
		t.Fatalf("virtual_ifaces mặc định sai: %v", c.VirtualIfaces)
	}
}

func TestMatchVirtualIface_Glob(t *testing.T) {
	c, _ := Load(writeYAML(t, "version: \"1.0\"\n"), schemaPath)
	if !c.MatchVirtualIface("br-abc") || !c.MatchVirtualIface("docker0") || c.MatchVirtualIface("eth0") || c.MatchVirtualIface("docker1") {
		t.Fatal("glob virtual_ifaces sai")
	}
}

func TestTunnelIface_ExcludesTunl0(t *testing.T) {
	c, _ := Load(writeYAML(t, "version: \"1.0\"\ntunnel: {ifaces: [\"tun*\", \"wg*\", \"tunl*\"]}\n"), schemaPath)
	if c.MatchTunnelIface("tunl0") || !c.MatchTunnelIface("wg0") || c.MatchTunnelIface("eth0") {
		t.Fatal("MatchTunnelIface sai")
	}
}

func TestThresholds_Defaults(t *testing.T) {
	c, _ := Load(writeYAML(t, "version: \"1.0\"\n"), schemaPath)
	if c.Thresholds != (Thresholds{PubWidePrefix: 28, BroadPrefix: 24, BroadIPRange: 256, MaxPortsPerSource: 2000}) {
		t.Fatalf("%+v", c.Thresholds)
	}
	c, _ = Load(writeYAML(t, "version: \"1.0\"\nthresholds: {broad_prefix: 16}\n"), schemaPath)
	if c.Thresholds.BroadPrefix != 16 || c.Thresholds.PubWidePrefix != 28 {
		t.Fatalf("%+v", c.Thresholds)
	}
}

func TestLoad_Version10And11StillAccepted(t *testing.T) {
	for _, v := range []string{"1.0", "1.1"} {
		if _, err := Load(writeYAML(t, "version: \""+v+"\"\n"), schemaPath); err != nil {
			t.Fatal(v, err)
		}
	}
}

func TestTunnelControlled_Loaded(t *testing.T) {
	c, err := Load(writeYAML(t, "version: \"1.2\"\ntunnel: {controlled: {ranges: [\"10.8.0.0/24\"], ifaces: [tun0]}}\n"), schemaPath)
	if err != nil || len(c.Tunnel.Controlled.Ranges) != 1 || !c.MatchControlledIface("tun0") {
		t.Fatalf("%v %+v", err, c.Tunnel)
	}
}

func TestOrder_ExposureGroup(t *testing.T) {
	c, _ := Load(writeYAML(t, "version: \"1.0\"\n"), schemaPath)
	seq := []string{"PUB-MGMT", "ANY-MGMT", "DOCKER-EXPOSED", "K8S-NODEPORT-EXPOSED", "FAKE-PRIVATE", "ALL-PORTS", "PUB-WIDE",
		"TUNNEL", "BROAD-MGMT", "BAD-RANGE", "PUB-SVC", "BROAD", "MANY-PORTS", "NO-FINAL-DROP", "IPV6-BYPASS", "FORWARD-OPEN", "FORWARD-LATERAL"}
	for i := 1; i < len(seq); i++ {
		if c.Order(seq[i-1]) >= c.Order(seq[i]) {
			t.Fatalf("%s phải đứng trước %s", seq[i-1], seq[i])
		}
	}
}

func TestSensitiveRanges_EmptyIsNotNil(t *testing.T) {
	c, err := Validate([]byte(`{"version":"1.2"}`), "../../../schemas/policy-config.v1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	if r := c.SensitiveRanges("tcp"); r == nil || len(r) != 0 {
		t.Fatalf("không cấu hình port nhạy cảm phải trả rỗng không nil (nil nghĩa là mọi port): %#v", r)
	}
}
