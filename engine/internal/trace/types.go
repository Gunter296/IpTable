// Package trace mô phỏng đường đi của một gói tin qua ruleset của một snapshot (D-218, D-220). Hàm thuần.
package trace

import (
	"errors"
	"net/netip"
)

// Packet là gói tin cần trace; Sport nil = giả định cổng nguồn bất kỳ, InIf rỗng = không xác định.
type Packet struct {
	Src, Dst netip.Addr
	Proto    string // tcp|udp|icmp
	Dport    *int
	Sport    *int
	InIf     string
}

// Step là một bước trong đường đi.
type Step struct {
	RuleFP     string `json:"rule_fp"`
	Occurrence int    `json:"occurrence"`
	Table      string `json:"table"`
	Chain      string `json:"chain"`
	Hook       string `json:"hook"`
	Position   int    `json:"position"`
	Action     string `json:"action"`
	Certainty  string `json:"certainty"` // matched | uncertain
}

// NATInfo ghi nhận NAT đã áp dụng hoặc sẽ áp dụng.
type NATInfo struct {
	DnatTo string `json:"dnat_to,omitempty"`
	Snat   string `json:"snat,omitempty"`
}

// Result là kết quả trace.
type Result struct {
	Verdict    string   `json:"verdict"` // accept|drop|reject|unknown
	NAT        *NATInfo `json:"nat"`
	Steps      []Step   `json:"steps"`
	Confidence string   `json:"confidence"` // full|partial
	Reasons    []string `json:"reasons"`
}

// Tri là kết quả khớp ba trạng thái.
type Tri int

// Các giá trị của Tri.
const (
	No Tri = iota
	Yes
	Unknown
)

// Lỗi của Trace.
var (
	ErrFamilyMismatch     = errors.New("src và dst khác family")
	ErrRulesetUnavailable = errors.New("ruleset không có sẵn")
)

// hookCtx là ngữ cảnh hook khi khớp rule.
type hookCtx struct {
	Hook       string
	OutIfKnown bool
}
