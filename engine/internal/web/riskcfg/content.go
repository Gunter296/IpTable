// Package riskcfg phục vụ Cấu hình rủi ro có phiên bản (Task 11, D-204, D-217): xem, lưu nháp, áp dụng từ đợt sau.
package riskcfg

// PolicySeverity là severity cấu hình cho một policy.
type PolicySeverity struct {
	Code     string `json:"code"`
	Group    string `json:"group"`
	Severity string `json:"severity"`
}

// Thresholds là các ngưỡng của Engine.
type Thresholds struct {
	PubWidePrefix      int `json:"pub_wide_prefix"`
	BroadPrefix        int `json:"broad_prefix"`
	BroadIPRange       int `json:"broad_iprange"`
	MaxPortsPerSource  int `json:"max_ports_per_source"`
	StaleSnapshotHours int `json:"stale_snapshot_hours"`
}

// Weights là trọng số điểm server theo severity (D-141).
type Weights struct {
	Critical int `json:"Critical"`
	High     int `json:"High"`
	Medium   int `json:"Medium"`
	Low      int `json:"Low"`
	Info     int `json:"Info"`
}

// Bands là mốc hạng điểm (D-141, D-209).
type Bands struct {
	MediumMin   int `json:"medium_min"`
	HighMin     int `json:"high_min"`
	CriticalMin int `json:"critical_min"`
}

// Content là nội dung cấu hình trao đổi với frontend.
type Content struct {
	PolicySeverities []PolicySeverity `json:"policy_severities"`
	SensitivePorts   string           `json:"sensitive_ports"`
	TunnelControlled string           `json:"tunnel_controlled"`
	Thresholds       Thresholds       `json:"thresholds"`
	Weights          Weights          `json:"weights"`
	Bands            Bands            `json:"bands"`
}

// Info là thông tin tham chiếu (từ policy_def) để hiển thị nhóm và severity mặc định.
type Info struct {
	Groups     map[string]string
	DefaultSev map[string]string
}

// Giá trị mặc định (D-141 và fixture hợp đồng).
var (
	defaultWeights    = Weights{Critical: 20, High: 10, Medium: 6, Low: 2, Info: 1}
	defaultBands      = Bands{MediumMin: 20, HighMin: 40, CriticalMin: 70}
	defaultThresholds = Thresholds{PubWidePrefix: 28, BroadPrefix: 24, BroadIPRange: 256, MaxPortsPerSource: 2000, StaleSnapshotHours: 36}
)

// defaultGroups là nhóm policy theo catalog khi policy_def chưa có dòng.
var defaultGroups = map[string]string{
	"PUB-MGMT": "exposure", "ANY-MGMT": "exposure", "PUB-WIDE": "exposure", "PUB-SVC": "exposure", "TUNNEL": "exposure",
	"BROAD-MGMT": "exposure", "BROAD": "exposure", "ALL-PORTS": "exposure", "MANY-PORTS": "exposure", "FAKE-PRIVATE": "exposure",
	"BAD-RANGE": "exposure", "DOCKER-EXPOSED": "exposure", "K8S-NODEPORT-EXPOSED": "exposure",
	"NO-FINAL-DROP": "chain_host", "IPV6-BYPASS": "chain_host", "FORWARD-OPEN": "chain_host", "FORWARD-LATERAL": "chain_host",
	"SHADOWED": "anomaly", "DEAD-AFTER-DROP": "anomaly", "REDUNDANT": "anomaly", "DUPLICATE": "anomaly",
	"DRIFT": "ops", "CAPTURE-INCOMPLETE": "ops", "COLLECTION-FAILED": "ops", "STALE": "ops", "K8S-CONTROL-PLANE": "ops",
}

// severities là tập severity hợp lệ (tên hiển thị) theo thứ tự nặng → nhẹ.
var severities = []string{"Critical", "High", "Medium", "Low", "Info"}

// FieldError là lỗi kiểm tra kèm tên trường cho frontend.
type FieldError struct {
	Field, Msg string
}

// Error trả thông điệp lỗi.
func (e *FieldError) Error() string { return e.Field + ": " + e.Msg }
