package model

// EngineInput là đầu vào duy nhất của lõi Evaluate (engine-input/1.1).
type EngineInput struct {
	SchemaVersion      string            `json:"schema_version"`
	Server             Server            `json:"server"`
	Snapshot           Snapshot          `json:"snapshot"`
	PolicyConfig       PolicyConfigRef   `json:"policy_config"`
	SectionStatus      map[string]string `json:"section_status"`
	Rulesets           []Ruleset         `json:"rulesets"`
	PersistentRulesets []Ruleset         `json:"persistent_rulesets"`
	Context            Context           `json:"context"`
	Derived            map[string]any    `json:"derived"`
}

// Server là thông tin định danh server.
type Server struct {
	IP            string  `json:"ip"`
	DcimName      *string `json:"dcim_name,omitempty"`
	Manager       *string `json:"manager,omitempty"`
	OSName        *string `json:"os_name,omitempty"`
	OSVersion     *string `json:"os_version,omitempty"`
	KernelRelease *string `json:"kernel_release,omitempty"`
	Arch          *string `json:"arch,omitempty"`
}

// Snapshot là thông tin ảnh chụp (không vào input_hash).
type Snapshot struct {
	SnapshotID       *int   `json:"snapshot_id,omitempty"`
	CollectedAt      string `json:"collected_at,omitempty"`
	RulesetVersionID *int   `json:"ruleset_version_id,omitempty"`
}

// PolicyConfigRef là tham chiếu cấu hình policy trong input.
type PolicyConfigRef struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
	Body    any    `json:"body,omitempty"`
}

// Context là dữ liệu ngoài ruleset mà policy cần.
type Context struct {
	Interfaces    []Interface     `json:"interfaces"`
	Routes        []Route         `json:"routes"`
	IPRules       []IPRule        `json:"ip_rules"`
	Listens       []Listen        `json:"listens"`
	Sysctl        Sysctl          `json:"sysctl"`
	DockerPublish []DockerPublish `json:"docker_publish"`
	Capture       []Capture       `json:"capture"`
	Processes     []Process       `json:"processes"`
}

// Addr là một địa chỉ gắn trên interface.
type Addr struct {
	Family string  `json:"family"`
	Cidr   string  `json:"cidr"`
	Scope  *string `json:"scope,omitempty"`
}

// Interface là một network interface.
type Interface struct {
	Name  string  `json:"name"`
	State *string `json:"state,omitempty"`
	Kind  *string `json:"kind,omitempty"`
	Addrs []Addr  `json:"addrs"`
}

// Route là một dòng bảng route (Dst nil = default).
type Route struct {
	Family  string  `json:"family"`
	Table   string  `json:"table"`
	Dst     *string `json:"dst"`
	Gateway *string `json:"gateway,omitempty"`
	Dev     *string `json:"dev,omitempty"`
	Proto   *string `json:"proto,omitempty"`
	Scope   *string `json:"scope,omitempty"`
}

// IPRule là một dòng `ip rule`.
type IPRule struct {
	Family   string  `json:"family"`
	Priority int     `json:"priority"`
	Selector *string `json:"selector,omitempty"`
	Table    *string `json:"table,omitempty"`
}

// Listen là một socket đang nghe (không có pid).
type Listen struct {
	Proto    string  `json:"proto"`
	Family   *string `json:"family,omitempty"`
	BindAddr string  `json:"bind_addr"`
	Port     int     `json:"port"`
	V6only   *bool   `json:"v6only,omitempty"`
	Exe      *string `json:"exe,omitempty"`
	User     *string `json:"user,omitempty"`
}

// Sysctl là các khoá sysctl; nil = không có dữ liệu.
type Sysctl struct {
	IPForward             *int `json:"ip_forward"`
	IPv6Forward           *int `json:"ipv6_forward"`
	DisableIPv6           *int `json:"disable_ipv6"`
	BridgeNfCallIptables  *int `json:"bridge_nf_call_iptables"`
	BridgeNfCallIp6tables *int `json:"bridge_nf_call_ip6tables"`
}

// DockerPublish là một cổng publish của container.
type DockerPublish struct {
	ContainerID   *string `json:"container_id,omitempty"`
	ContainerName *string `json:"container_name,omitempty"`
	HostIP        *string `json:"host_ip,omitempty"`
	HostPort      *int    `json:"host_port,omitempty"`
	Proto         *string `json:"proto,omitempty"`
	ContainerIP   *string `json:"container_ip,omitempty"`
	ContainerPort *int    `json:"container_port,omitempty"`
}

// Capture là completeness check của một family/table.
type Capture struct {
	Family        string `json:"family"`
	Table         string `json:"table"`
	ExpectedRules *int   `json:"expected_rules"`
	CapturedRules *int   `json:"captured_rules"`
}

// Process là một process (chỉ exe và user).
type Process struct {
	Exe  string  `json:"exe"`
	User *string `json:"user,omitempty"`
}
