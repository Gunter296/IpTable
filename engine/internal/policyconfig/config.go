// Package policyconfig nạp cấu hình policy từ YAML hoặc JSON body, validate schema và tính sha256 canonical (D-217).
package policyconfig

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"itablev2/engine/internal/canon"
	"itablev2/engine/internal/schemas"
)

// DefaultOrder là thứ tự ưu tiên policy (theo catalog) khi chọn finding chính, độc lập với định dạng nguồn.
// Thứ tự gộp theo D-249 (điểm tự chọn 2): phơi lộ nặng trước, rồi chain-host, quan hệ rule, vận hành.
var DefaultOrder = []string{
	"PUB-MGMT", "ANY-MGMT", "DOCKER-EXPOSED", "K8S-NODEPORT-EXPOSED", "FAKE-PRIVATE", "ALL-PORTS",
	"PUB-WIDE", "TUNNEL", "BROAD-MGMT", "BAD-RANGE", "PUB-SVC", "BROAD", "MANY-PORTS", "NO-FINAL-DROP",
	"IPV6-BYPASS", "FORWARD-OPEN", "FORWARD-LATERAL", "SHADOWED", "DEAD-AFTER-DROP", "DRIFT",
	"REDUNDANT", "DUPLICATE", "CAPTURE-INCOMPLETE", "COLLECTION-FAILED", "STALE", "K8S-CONTROL-PLANE",
}

// defaultDisabled là các policy tạm hoãn (D-021, D-022).
var defaultDisabled = map[string]bool{"STALE": true, "K8S-CONTROL-PLANE": true}

// PolicySetting là cấu hình của một policy.
type PolicySetting struct {
	Enabled bool
	// Severity là mức chung (dạng chuỗi); SeverityBy là mức theo chiều (dạng object, D-136).
	Severity    string
	SeverityBy  map[string]string
	Group       string
	OriginScope string
}

// TunnelControlled là VPN đã kiểm soát (D-158): dải và interface.
type TunnelControlled struct {
	Ranges []string
	Ifaces []string
}

// Tunnel là khối tunnel của cấu hình (D-158…D-160).
type Tunnel struct {
	Ifaces     []string
	Ranges     []string
	Controlled TunnelControlled
}

// Thresholds là các ngưỡng số của policy phơi lộ và gộp ngang (D-249 H1).
type Thresholds struct {
	PubWidePrefix     int
	BroadPrefix       int
	BroadIPRange      int
	MaxPortsPerSource int
}

// Config là cấu hình policy đã nạp.
type Config struct {
	Version        string
	SHA256         string
	SensitivePorts map[string][][2]int
	Policies       map[string]PolicySetting
	VirtualIfaces  []string
	Tunnel         Tunnel
	Thresholds     Thresholds
}

// Mặc định khi file cấu hình thiếu khối (D-249).
var (
	defaultVirtualIfaces = []string{"docker0", "br-*", "virbr*", "cni*", "cali*", "flannel*", "veth*"}
	defaultTunnelIfaces  = []string{"tun*", "wg*", "gre*", "ppp*", "vti*", "ipsec*"}
	defaultThresholds    = Thresholds{PubWidePrefix: 28, BroadPrefix: 24, BroadIPRange: 256, MaxPortsPerSource: 2000}
)

// rawConfig là dạng JSON của body để giải mã.
type rawConfig struct {
	Version        string              `json:"version"`
	SensitivePorts map[string][][2]int `json:"sensitive_ports"`
	Policies       map[string]struct {
		Enabled     *bool  `json:"enabled"`
		Severity    any    `json:"severity"`
		Group       string `json:"group"`
		OriginScope string `json:"origin_scope"`
	} `json:"policies"`
	VirtualIfaces []string `json:"virtual_ifaces"`
	Tunnel        struct {
		Ifaces     []string `json:"ifaces"`
		Ranges     []string `json:"ranges"`
		Controlled struct {
			Ranges []string `json:"ranges"`
			Ifaces []string `json:"ifaces"`
		} `json:"controlled"`
	} `json:"tunnel"`
	Thresholds struct {
		PubWidePrefix     int `json:"pub_wide_prefix"`
		BroadPrefix       int `json:"broad_prefix"`
		BroadIPRange      int `json:"broad_iprange"`
		MaxPortsPerSource int `json:"max_ports_per_source"`
	} `json:"thresholds"`
}

// Load đọc file YAML, giải mã thành JSON generic rồi validate và dựng Config.
func Load(path, schemaPath string) (*Config, error) {
	body, err := LoadBody(path)
	if err != nil {
		return nil, err
	}
	return Validate(body, schemaPath)
}

// LoadBody đọc file YAML và trả nội dung dạng JSON (chưa validate); dùng cho `config import`.
func LoadBody(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("đọc config: %w", err)
	}
	var doc any
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("YAML sai: %w", err)
	}
	body, err := json.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("chuyển YAML sang JSON: %w", err)
	}
	return body, nil
}

// Validate nhận body JSON thô (đường DB), validate schema, áp mặc định và tính sha256.
func Validate(body []byte, schemaPath string) (*Config, error) {
	sch, err := schemas.Compile(schemaPath)
	if err != nil {
		return nil, fmt.Errorf("nạp schema config: %w", err)
	}
	if err := schemas.ValidateBytes(sch, body); err != nil {
		return nil, fmt.Errorf("config sai schema: %w", err)
	}
	var generic any
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(&generic); err != nil {
		return nil, err
	}
	return build(generic, body)
}

// build là hàm chung của Load và Validate: tính sha256 canonical trước khi áp mặc định.
func build(generic any, body []byte) (*Config, error) {
	cb, err := canon.Marshal(generic)
	if err != nil {
		return nil, err
	}
	var raw rawConfig
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, fmt.Errorf("giải mã config: %w", err)
	}
	c := &Config{Version: raw.Version, SHA256: canon.SHA256Hex(cb),
		SensitivePorts: raw.SensitivePorts, Policies: map[string]PolicySetting{}}
	for code, p := range raw.Policies {
		s := PolicySetting{Enabled: !defaultDisabled[code]}
		if p.Enabled != nil {
			s.Enabled = *p.Enabled
		}
		s.Group, s.OriginScope = p.Group, p.OriginScope
		s.Severity, s.SeverityBy = parseSeverity(p.Severity)
		c.Policies[code] = s
	}
	c.applyBlocks(&raw)
	return c, nil
}

// applyBlocks nạp virtual_ifaces, tunnel và thresholds, thiếu khối thì dùng mặc định.
func (c *Config) applyBlocks(raw *rawConfig) {
	c.VirtualIfaces = orDefault(raw.VirtualIfaces, defaultVirtualIfaces)
	c.Tunnel = Tunnel{Ifaces: orDefault(raw.Tunnel.Ifaces, defaultTunnelIfaces), Ranges: raw.Tunnel.Ranges,
		Controlled: TunnelControlled{Ranges: raw.Tunnel.Controlled.Ranges, Ifaces: raw.Tunnel.Controlled.Ifaces}}
	t := raw.Thresholds
	c.Thresholds = Thresholds{PubWidePrefix: intOr(t.PubWidePrefix, defaultThresholds.PubWidePrefix),
		BroadPrefix: intOr(t.BroadPrefix, defaultThresholds.BroadPrefix), BroadIPRange: intOr(t.BroadIPRange, defaultThresholds.BroadIPRange),
		MaxPortsPerSource: intOr(t.MaxPortsPerSource, defaultThresholds.MaxPortsPerSource)}
}

// orDefault trả bản sao của v, hoặc của def khi v rỗng.
func orDefault(v, def []string) []string {
	if len(v) == 0 {
		v = def
	}
	return append([]string(nil), v...)
}

// intOr trả v nếu khác 0, ngược lại def.
func intOr(v, def int) int {
	if v == 0 {
		return def
	}
	return v
}

// globMatch so khớp tên với mẫu đơn giản: `*` chỉ ở cuối (tiền tố), còn lại so bằng.
func globMatch(pattern, name string) bool {
	if strings.HasSuffix(pattern, "*") {
		return strings.HasPrefix(name, strings.TrimSuffix(pattern, "*"))
	}
	return pattern == name
}

// matchAny cho biết tên khớp một mẫu trong danh sách.
func matchAny(patterns []string, name string) bool {
	for _, p := range patterns {
		if globMatch(p, name) {
			return true
		}
	}
	return false
}

// MatchVirtualIface cho biết interface thuộc nhóm ảo (docker0, br-*, ...).
func (c *Config) MatchVirtualIface(name string) bool { return matchAny(c.VirtualIfaces, name) }

// MatchTunnelIface cho biết interface là tunnel (loại tunl0 cố định vì là IPIP của Calico, D-159).
func (c *Config) MatchTunnelIface(name string) bool {
	return name != "tunl0" && matchAny(c.Tunnel.Ifaces, name)
}

// MatchControlledIface cho biết interface thuộc VPN đã kiểm soát (D-158).
func (c *Config) MatchControlledIface(name string) bool {
	return matchAny(c.Tunnel.Controlled.Ifaces, name)
}

// parseSeverity tách severity dạng chuỗi hoặc object theo chiều.
func parseSeverity(v any) (string, map[string]string) {
	switch x := v.(type) {
	case string:
		return x, nil
	case map[string]any:
		by := map[string]string{}
		for k, e := range x {
			if str, ok := e.(string); ok {
				by[k] = str
			}
		}
		return "", by
	}
	return "", nil
}

// defaultSeverity là mức mặc định của nhóm quan hệ rule khi file cấu hình không khai (spec mục 7).
var defaultSeverity = map[string]map[string]string{
	"SHADOWED":        {"blocked_rule_ineffective": "high", "allowed_rule_ineffective": "medium"},
	"DEAD-AFTER-DROP": {"": "medium"},
	"REDUNDANT":       {"": "low"},
}

// SeverityFor trả severity của policy theo chiều dir: object theo chiều nếu có, rồi chuỗi chung, rồi mặc định.
func (c *Config) SeverityFor(code, dir string) string {
	if s, ok := c.Policies[code]; ok {
		if v := s.SeverityBy[dir]; v != "" {
			return v
		}
		if s.Severity != "" {
			return s.Severity
		}
	}
	if d, ok := defaultSeverity[code]; ok {
		if v := d[dir]; v != "" {
			return v
		}
		return d[""]
	}
	return ""
}

// Group trả nhóm hiển thị của policy ("anomaly", ...), rỗng nếu không khai.
func (c *Config) Group(code string) string { return c.Policies[code].Group }

// Enabled cho biết policy có chạy không; thiếu cấu hình thì mặc định bật trừ STALE và K8S-CONTROL-PLANE.
func (c *Config) Enabled(code string) bool {
	if s, ok := c.Policies[code]; ok {
		return s.Enabled
	}
	return !defaultDisabled[code]
}

// IsSensitive cho biết port của proto có nằm trong danh sách nhạy cảm không.
func (c *Config) IsSensitive(proto string, port int) bool {
	for _, r := range c.SensitivePorts[proto] {
		if port >= r[0] && port <= r[1] {
			return true
		}
	}
	return false
}

// SensitiveRanges trả dải port nhạy cảm của proto (đã sắp).
func (c *Config) SensitiveRanges(proto string) [][2]int {
	out := append([][2]int{}, c.SensitivePorts[proto]...) // không nil: NewPortSet(nil) nghĩa là mọi port
	sort.Slice(out, func(i, j int) bool { return out[i][0] < out[j][0] })
	return out
}

// Order trả vị trí ưu tiên của policy; mã chưa biết xếp sau mọi mã đã biết (người gọi tự phân xử theo mã).
func (c *Config) Order(code string) int {
	for i, k := range DefaultOrder {
		if k == code {
			return i
		}
	}
	return len(DefaultOrder)
}
