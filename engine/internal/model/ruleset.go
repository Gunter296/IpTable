// Package model chứa các struct dữ liệu theo schema engine-input, canonical-ruleset, finding, edge.
package model

// Ruleset là một canonical-ruleset/1.0 (contract 2).
type Ruleset struct {
	SchemaVersion  string         `json:"schema_version"`
	ParserVersion  string         `json:"parser_version,omitempty"`
	ServerIP       string         `json:"server_ip"`
	CollectedAt    string         `json:"collected_at"`
	Source         Source         `json:"source"`
	CaptureQuality CaptureQuality `json:"capture_quality"`
	Chains         []Chain        `json:"chains"`
	Sets           []Set          `json:"sets"`
}

// Source mô tả nguồn của ruleset (backend, origin, section).
type Source struct {
	Backend     string  `json:"backend"`
	ToolVersion *string `json:"tool_version,omitempty"`
	Origin      string  `json:"origin"`
	SectionCode string  `json:"section_code"`
	FamilyScope string  `json:"family_scope,omitempty"`
}

// CaptureQuality là kết quả completeness check của ruleset.
type CaptureQuality struct {
	Status        string  `json:"status"`
	ExpectedRules *int    `json:"expected_rules,omitempty"`
	CapturedRules *int    `json:"captured_rules,omitempty"`
	Note          *string `json:"note,omitempty"`
}

// Set là một ipset/nft set.
type Set struct {
	Name    string   `json:"name"`
	Type    string   `json:"type"`
	Family  *string  `json:"family,omitempty"`
	Members []string `json:"members"`
}

// Chain là một chain của ruleset.
type Chain struct {
	Family    string  `json:"family"`
	Table     string  `json:"table"`
	Name      string  `json:"name"`
	Builtin   bool    `json:"builtin"`
	Hook      *string `json:"hook"`
	Priority  *int    `json:"priority"`
	Policy    *string `json:"policy"`
	OriginTag string  `json:"origin_tag"`
	Rules     []Rule  `json:"rules"`
}

// HookName trả hook của chain, rỗng nếu không phải base chain.
func (c *Chain) HookName() string {
	if c.Hook == nil {
		return ""
	}
	return *c.Hook
}

// PolicyName trả policy của chain ở dạng chữ hoa ("ACCEPT"/"DROP"), rỗng nếu không có.
func (c *Chain) PolicyName() string {
	if c.Policy == nil {
		return ""
	}
	return upper(*c.Policy)
}

// Rule là một rule đã chuẩn hoá.
type Rule struct {
	Position       int       `json:"position"`
	FileLine       *int      `json:"file_line,omitempty"`
	Raw            string    `json:"raw"`
	OriginTag      string    `json:"origin_tag"`
	Match          Match     `json:"match"`
	Verdict        Verdict   `json:"verdict"`
	Counters       *Counters `json:"counters,omitempty"`
	Comment        *string   `json:"comment,omitempty"`
	MatchPrecision string    `json:"match_precision"`
	EffectiveMatch string    `json:"effective_match"`
	Fingerprint    string    `json:"fingerprint"`
	Occurrence     int       `json:"occurrence"`
	Warnings       []Warning `json:"warnings,omitempty"`
}

// Counters là bộ đếm gói/byte (không vào input_hash).
type Counters struct {
	Pkts  int64 `json:"pkts"`
	Bytes int64 `json:"bytes"`
}

// Warning là cảnh báo của parser trên một rule.
type Warning struct {
	Code   string  `json:"code"`
	Detail *string `json:"detail,omitempty"`
}

// TCPFlags là điều kiện cờ TCP.
type TCPFlags struct {
	Mask []string `json:"mask,omitempty"`
	Set  []string `json:"set,omitempty"`
}

// Limit là điều kiện `-m limit`.
type Limit struct {
	Rate  string `json:"rate,omitempty"`
	Burst *int   `json:"burst,omitempty"`
}

// Match là các điều kiện của rule; nil = tất cả, rỗng = không khớp gì (D-012).
type Match struct {
	Src              []string  `json:"src"`
	Dst              []string  `json:"dst"`
	SrcNeg           bool      `json:"src_neg,omitempty"`
	DstNeg           bool      `json:"dst_neg,omitempty"`
	SrcSet           *string   `json:"src_set,omitempty"`
	DstSet           *string   `json:"dst_set,omitempty"`
	SrcSetNeg        bool      `json:"src_set_neg,omitempty"`
	DstSetNeg        bool      `json:"dst_set_neg,omitempty"`
	SrcRangeRaw      *string   `json:"src_range_raw,omitempty"`
	DstRangeRaw      *string   `json:"dst_range_raw,omitempty"`
	Proto            *string   `json:"proto"`
	ProtoNeg         bool      `json:"proto_neg,omitempty"`
	Sport            [][2]int  `json:"sport"`
	Dport            [][2]int  `json:"dport"`
	AnyPort          [][2]int  `json:"any_port,omitempty"`
	PortNeg          bool      `json:"port_neg,omitempty"`
	IcmpType         *string   `json:"icmp_type,omitempty"`
	TCPFlags         *TCPFlags `json:"tcp_flags,omitempty"`
	InIf             *string   `json:"in_if,omitempty"`
	OutIf            *string   `json:"out_if,omitempty"`
	InIfNeg          bool      `json:"in_if_neg,omitempty"`
	OutIfNeg         bool      `json:"out_if_neg,omitempty"`
	PhysdevIn        *string   `json:"physdev_in,omitempty"`
	PhysdevOut       *string   `json:"physdev_out,omitempty"`
	PhysdevIsBridged *bool     `json:"physdev_is_bridged,omitempty"`
	State            []string  `json:"state,omitempty"`
	StateNeg         bool      `json:"state_neg,omitempty"`
	SrcType          *string   `json:"src_type,omitempty"`
	DstType          *string   `json:"dst_type,omitempty"`
	AddrtypeNeg      bool      `json:"addrtype_neg,omitempty"`
	MacSource        *string   `json:"mac_source,omitempty"`
	PktType          *string   `json:"pkt_type,omitempty"`
	Limit            *Limit    `json:"limit,omitempty"`
	UnmodeledMatches []string  `json:"unmodeled_matches"`
}

// Verdict là hành động của rule.
type Verdict struct {
	Kind    string         `json:"kind"`
	Target  *string        `json:"target,omitempty"`
	Options map[string]any `json:"options,omitempty"`
}

// TargetName trả target của verdict, rỗng nếu không có.
func (v Verdict) TargetName() string {
	if v.Target == nil {
		return ""
	}
	return *v.Target
}

// Option trả giá trị option dạng chuỗi, rỗng nếu không có hoặc không phải chuỗi.
func (v Verdict) Option(key string) string {
	if s, ok := v.Options[key].(string); ok {
		return s
	}
	return ""
}

// upper đổi ASCII sang chữ hoa mà không phụ thuộc gói strings ở file model.
func upper(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'a' && c <= 'z' {
			b[i] = c - 32
		}
	}
	return string(b)
}
