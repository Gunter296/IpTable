package model

// PathStep là một bước jump trên đường từ base chain tới rule.
type PathStep struct {
	Chain    string `json:"chain"`
	Position int    `json:"position"`
}

// RuleRef tham chiếu một rule trong finding/edge (finding/1.1 ruleRef).
type RuleRef struct {
	Family      string  `json:"family"`
	Table       string  `json:"table"`
	Chain       string  `json:"chain"`
	Fingerprint string  `json:"fingerprint"`
	Occurrence  int     `json:"occurrence"`
	Position    int     `json:"position"`
	FileLine    *int    `json:"file_line,omitempty"`
	Raw         string  `json:"raw"`
	Comment     *string `json:"comment,omitempty"`
}

// Evidence là một bằng chứng của finding.
type Evidence struct {
	Kind   string         `json:"kind"`
	Role   *string        `json:"role,omitempty"`
	Rule   *RuleRef       `json:"rule,omitempty"`
	Detail string         `json:"detail"`
	Data   map[string]any `json:"data,omitempty"`
}

// Subject là đối tượng của finding.
type Subject struct {
	Scope   string   `json:"scope"`
	Rule    *RuleRef `json:"rule,omitempty"`
	Family  *string  `json:"family,omitempty"`
	Table   *string  `json:"table,omitempty"`
	Chain   *string  `json:"chain,omitempty"`
	Proto   *string  `json:"proto,omitempty"`
	Port    *int     `json:"port,omitempty"`
	RefName *string  `json:"ref_name,omitempty"`
}

// Finding theo finding/1.1.
type Finding struct {
	FindingKey string     `json:"finding_key"`
	PolicyCode string     `json:"policy_code"`
	Severity   string     `json:"severity"`
	Confidence string     `json:"confidence"`
	Subject    Subject    `json:"subject"`
	Message    string     `json:"message"`
	Evidence   []Evidence `json:"evidence"`
	Primary    bool       `json:"primary"`
	PrimaryKey *string    `json:"primary_key"`
	Lifecycle  any        `json:"lifecycle,omitempty"`
	// SubjectKey là khoá chủ thể nội bộ (không xuất ra JSON) để gắn finding chính/phụ.
	SubjectKey string `json:"-"`
}

// BlockedBy là phần nguồn đã bị rule phía trên chặn.
type BlockedBy struct {
	SrcCIDR string  `json:"src_cidr"`
	Rule    RuleRef `json:"rule"`
}

// PublishTarget là đích container của cạnh publish.
type PublishTarget struct {
	ContainerIP   string  `json:"container_ip"`
	ContainerPort int     `json:"container_port"`
	ContainerName *string `json:"container_name"`
}

// Edge theo edge/1.1 (thêm confidence so với 1.0, D-249 H4).
type Edge struct {
	EdgeKey       string         `json:"edge_key"`
	Kind          string         `json:"kind"`
	Family        string         `json:"family"`
	Src           []string       `json:"src"`
	SrcNeg        bool           `json:"src_neg"`
	InIf          *string        `json:"in_if"`
	Dst           []string       `json:"dst"`
	Proto         *string        `json:"proto"`
	Dport         [][2]int       `json:"dport"`
	PublishTarget *PublishTarget `json:"publish_target"`
	Effectiveness string         `json:"effectiveness"`
	// Confidence là độ tin cậy của cạnh (edge/1.1): partial khi dữ liệu thu thập của family bị thiếu (D-152).
	Confidence string      `json:"confidence"`
	BlockedBy  []BlockedBy `json:"blocked_by"`
	Rule       RuleRef     `json:"rule"`
	Path       []PathStep  `json:"path"`
	OriginTag  string      `json:"origin_tag"`
}

// MissingSection là một section bắt buộc bị thiếu.
type MissingSection struct {
	Code   string `json:"code"`
	Status string `json:"status"`
}

// Skipped là một policy bị bỏ qua vì thiếu dữ liệu.
type Skipped struct {
	PolicyCode      string           `json:"policy_code"`
	MissingSections []MissingSection `json:"missing_sections"`
	Reason          string           `json:"reason"`
}

// EngineResult theo engine-result/1.0.
type EngineResult struct {
	SchemaVersion    string    `json:"schema_version"`
	EngineVersion    string    `json:"engine_version"`
	PolicySetVersion string    `json:"policy_set_version"`
	InputHash        string    `json:"input_hash"`
	ServerIP         string    `json:"server_ip"`
	SnapshotID       *int      `json:"snapshot_id"`
	RulesetVersionID *int      `json:"ruleset_version_id"`
	Findings         []Finding `json:"findings"`
	Edges            []Edge    `json:"edges"`
	Skipped          []Skipped `json:"skipped"`
}

// RuleRefOf dựng RuleRef từ chain và rule.
func RuleRefOf(c *Chain, r *Rule) RuleRef {
	return RuleRef{
		Family: c.Family, Table: c.Table, Chain: c.Name,
		Fingerprint: r.Fingerprint, Occurrence: r.Occurrence,
		Position: r.Position, FileLine: r.FileLine, Raw: r.Raw, Comment: r.Comment,
	}
}
