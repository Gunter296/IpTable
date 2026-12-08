// Package policyconfig nạp cấu hình policy từ YAML hoặc JSON body, validate schema và tính sha256 canonical (D-217).
package policyconfig

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"sort"

	"gopkg.in/yaml.v3"

	"itablev2/engine/internal/canon"
	"itablev2/engine/internal/schemas"
)

// DefaultOrder là thứ tự ưu tiên policy (theo catalog) khi chọn finding chính, độc lập với định dạng nguồn.
var DefaultOrder = []string{
	"PUB-MGMT", "ANY-MGMT", "PUB-WIDE", "PUB-SVC", "TUNNEL", "BROAD-MGMT", "BROAD", "ALL-PORTS",
	"MANY-PORTS", "FAKE-PRIVATE", "BAD-RANGE", "NO-FINAL-DROP", "DOCKER-EXPOSED", "K8S-NODEPORT-EXPOSED",
	"IPV6-BYPASS", "FORWARD-OPEN", "FORWARD-LATERAL", "SHADOWED", "DEAD-AFTER-DROP", "DRIFT",
	"REDUNDANT", "DUPLICATE", "CAPTURE-INCOMPLETE", "COLLECTION-FAILED", "STALE", "K8S-CONTROL-PLANE",
}

// defaultDisabled là các policy tạm hoãn (D-021, D-022).
var defaultDisabled = map[string]bool{"STALE": true, "K8S-CONTROL-PLANE": true}

// PolicySetting là cấu hình của một policy.
type PolicySetting struct {
	Enabled  bool
	Severity string
}

// Config là cấu hình policy đã nạp.
type Config struct {
	Version        string
	SHA256         string
	SensitivePorts map[string][][2]int
	Policies       map[string]PolicySetting
}

// rawConfig là dạng JSON của body để giải mã.
type rawConfig struct {
	Version        string              `json:"version"`
	SensitivePorts map[string][][2]int `json:"sensitive_ports"`
	Policies       map[string]struct {
		Enabled  *bool `json:"enabled"`
		Severity any   `json:"severity"`
	} `json:"policies"`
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
		if sev, ok := p.Severity.(string); ok {
			s.Severity = sev
		}
		c.Policies[code] = s
	}
	return c, nil
}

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
	out := append([][2]int(nil), c.SensitivePorts[proto]...)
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
