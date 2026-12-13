package riskcfg

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"itablev2/engine/internal/policyconfig"
)

var (
	codeRe  = regexp.MustCompile(`^[A-Z0-9-]+$`)
	ifaceRe = regexp.MustCompile(`^[A-Za-z0-9_.+-]{1,15}$`)
)

// title viết hoa chữ đầu (critical → Critical).
func title(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + strings.ToLower(s[1:])
}

// FromBody đổi body policy config (JSON) sang Content; thiếu thì dùng mặc định.
func FromBody(body []byte, info Info) (Content, error) {
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		return Content{}, err
	}
	c := Content{Thresholds: defaultThresholds, Weights: defaultWeights, Bands: defaultBands}
	c.PolicySeverities = policyList(m, info)
	c.SensitivePorts = portsText(m["sensitive_ports"])
	c.TunnelControlled = tunnelText(m["tunnel"])
	readThresholds(m["thresholds"], &c.Thresholds)
	readScoring(m["scoring"], &c)
	return c, nil
}

// policyList dựng danh sách policy (theo thứ tự ưu tiên của catalog, rồi các mã khác theo tên).
func policyList(m map[string]any, info Info) []PolicySeverity {
	pols, _ := m["policies"].(map[string]any)
	codes := append([]string{}, policyconfig.DefaultOrder...)
	known := map[string]bool{}
	for _, c := range codes {
		known[c] = true
	}
	var extra []string
	for c := range pols {
		if !known[c] {
			extra = append(extra, c)
		}
	}
	sort.Strings(extra)
	out := make([]PolicySeverity, 0, len(codes)+len(extra))
	for _, code := range append(codes, extra...) {
		p, _ := pols[code].(map[string]any)
		out = append(out, PolicySeverity{Code: code, Group: groupOf(code, info), Severity: sevOf(p, code, info)})
	}
	return out
}

// groupOf trả nhóm của policy (policy_def trước, catalog sau).
func groupOf(code string, info Info) string {
	if g := info.Groups[code]; g != "" {
		return g
	}
	if g := defaultGroups[code]; g != "" {
		return g
	}
	return "ops"
}

// sevOf trả severity hiển thị: cấu hình (chuỗi hoặc cao nhất của map) → mặc định policy_def → Medium.
func sevOf(p map[string]any, code string, info Info) string {
	switch v := p["severity"].(type) {
	case string:
		return title(v)
	case map[string]any:
		best := ""
		for _, x := range v {
			if s, ok := x.(string); ok && rank(title(s)) > rank(best) {
				best = title(s)
			}
		}
		if best != "" {
			return best
		}
	}
	if d := info.DefaultSev[code]; d != "" {
		return title(d)
	}
	return "Medium"
}

// rank trả độ nặng của tên severity (0 nếu không hợp lệ).
func rank(s string) int {
	for i, n := range severities {
		if n == s {
			return len(severities) - i
		}
	}
	return 0
}

// portsText đổi {tcp:[[a,b]],udp:[[a,b]]} thành "22,5900-5910,udp/161-162".
func portsText(v any) string {
	m, _ := v.(map[string]any)
	var parts []string
	for _, proto := range []string{"tcp", "udp"} {
		list, _ := m[proto].([]any)
		for _, r := range list {
			pair, _ := r.([]any)
			if len(pair) != 2 {
				continue
			}
			lo, hi := int(num(pair[0])), int(num(pair[1]))
			t := strconv.Itoa(lo)
			if hi != lo {
				t += "-" + strconv.Itoa(hi)
			}
			if proto == "udp" {
				t = "udp/" + t
			}
			parts = append(parts, t)
		}
	}
	return strings.Join(parts, ",")
}

// num đọc số JSON.
func num(v any) float64 {
	f, _ := v.(float64)
	return f
}

// tunnelText đổi tunnel.controlled {ranges, ifaces} thành "cidr,iface".
func tunnelText(v any) string {
	t, _ := v.(map[string]any)
	ctl, _ := t["controlled"].(map[string]any)
	var parts []string
	for _, k := range []string{"ranges", "ifaces"} {
		list, _ := ctl[k].([]any)
		for _, x := range list {
			if s, ok := x.(string); ok {
				parts = append(parts, s)
			}
		}
	}
	return strings.Join(parts, ",")
}

// readThresholds đọc các ngưỡng có mặt trong body.
func readThresholds(v any, t *Thresholds) {
	m, _ := v.(map[string]any)
	set := func(dst *int, key string) {
		if x, ok := m[key].(float64); ok {
			*dst = int(x)
		}
	}
	set(&t.PubWidePrefix, "pub_wide_prefix")
	set(&t.BroadPrefix, "broad_prefix")
	set(&t.BroadIPRange, "broad_iprange")
	set(&t.MaxPortsPerSource, "max_ports_per_source")
	set(&t.StaleSnapshotHours, "stale_snapshot_hours")
}

// readScoring đọc scoring.weights/bands nếu có.
func readScoring(v any, c *Content) {
	m, _ := v.(map[string]any)
	if w, ok := m["weights"].(map[string]any); ok {
		for k, dst := range map[string]*int{"Critical": &c.Weights.Critical, "High": &c.Weights.High, "Medium": &c.Weights.Medium,
			"Low": &c.Weights.Low, "Info": &c.Weights.Info} {
			if x, ok := w[k].(float64); ok {
				*dst = int(x)
			}
		}
	}
	if b, ok := m["bands"].(map[string]any); ok {
		for k, dst := range map[string]*int{"medium_min": &c.Bands.MediumMin, "high_min": &c.Bands.HighMin, "critical_min": &c.Bands.CriticalMin} {
			if x, ok := b[k].(float64); ok {
				*dst = int(x)
			}
		}
	}
}

// ToBody trộn Content vào body gốc (giữ mọi khoá lạ) và trả body mới; lỗi là *FieldError.
func ToBody(c Content, base []byte) ([]byte, error) { return ToBodyInfo(c, base, Info{}) }

// ToBodyInfo như ToBody; info cho biết severity mặc định đang hiển thị để chỉ ghi các policy người dùng thật sự đổi.
func ToBodyInfo(c Content, base []byte, info Info) ([]byte, error) {
	var m map[string]any
	if err := json.Unmarshal(base, &m); err != nil {
		return nil, err
	}
	if err := c.check(); err != nil {
		return nil, err
	}
	shown, _ := FromBody(base, info)
	if err := applyPolicies(m, c.PolicySeverities, shown.PolicySeverities); err != nil {
		return nil, err
	}
	sp, err := parsePorts(c.SensitivePorts)
	if err != nil {
		return nil, err
	}
	m["sensitive_ports"] = sp
	if err := applyTunnel(m, c.TunnelControlled); err != nil {
		return nil, err
	}
	applyNumbers(m, c)
	return json.Marshal(m)
}

// applyPolicies ghi severity đã đổi (so với bản đang hiển thị) vào policies, giữ enabled và severity dạng map chưa đụng tới.
func applyPolicies(m map[string]any, in, shown []PolicySeverity) error {
	old := map[string]string{}
	for _, p := range shown {
		old[p.Code] = p.Severity
	}
	pols, _ := m["policies"].(map[string]any)
	if pols == nil {
		pols = map[string]any{}
	}
	for _, p := range in {
		if old[p.Code] == p.Severity {
			continue
		}
		e, _ := pols[p.Code].(map[string]any)
		if e == nil {
			e = map[string]any{}
		}
		e["severity"] = strings.ToLower(p.Severity)
		pols[p.Code] = e
	}
	m["policies"] = pols
	return nil
}

// check kiểm tra mọi trường số, severity và mã policy của Content.
func (c Content) check() error {
	for i, p := range c.PolicySeverities {
		if !codeRe.MatchString(p.Code) {
			return &FieldError{fmt.Sprintf("policy_severities[%d].code", i), "Mã policy không hợp lệ."}
		}
		if rank(p.Severity) == 0 {
			return &FieldError{fmt.Sprintf("policy_severities[%d].severity", i), "Severity phải là Critical, High, Medium, Low hoặc Info."}
		}
	}
	t := c.Thresholds
	for _, chk := range []struct {
		f         string
		v, lo, hi int
	}{{"thresholds.pub_wide_prefix", t.PubWidePrefix, 1, 32}, {"thresholds.broad_prefix", t.BroadPrefix, 1, 32},
		{"thresholds.broad_iprange", t.BroadIPRange, 1, 1 << 31}, {"thresholds.max_ports_per_source", t.MaxPortsPerSource, 1, 65535}, {"thresholds.stale_snapshot_hours", t.StaleSnapshotHours, 1, 24 * 365},
		{"weights.Critical", c.Weights.Critical, 0, 1000}, {"weights.High", c.Weights.High, 0, 1000}, {"weights.Medium", c.Weights.Medium, 0, 1000},
		{"weights.Low", c.Weights.Low, 0, 1000}, {"weights.Info", c.Weights.Info, 0, 1000}} {
		if chk.v < chk.lo || chk.v > chk.hi {
			return &FieldError{chk.f, fmt.Sprintf("Giá trị phải trong khoảng %d–%d.", chk.lo, chk.hi)}
		}
	}
	b := c.Bands
	if b.MediumMin < 1 || b.MediumMin >= b.HighMin || b.HighMin >= b.CriticalMin || b.CriticalMin > 100 {
		return &FieldError{"bands", "Mốc phải thoả 0 < Medium < High < Critical ≤ 100."}
	}
	return nil
}

// parsePorts đổi "22,5900-5910,udp/161-162" thành {tcp:[[a,b]],udp:[[a,b]]}.
func parsePorts(s string) (map[string]any, error) {
	out := map[string]any{"tcp": [][2]int{}, "udp": [][2]int{}}
	for _, tok := range splitList(s) {
		proto, rng := "tcp", tok
		if r, ok := strings.CutPrefix(tok, "udp/"); ok {
			proto, rng = "udp", r
		} else if r, ok := strings.CutPrefix(tok, "tcp/"); ok {
			rng = r
		}
		lo, hi, err := parseRange(rng)
		if err != nil {
			return nil, &FieldError{"sensitive_ports", "Cổng không hợp lệ: '" + tok + "' (dạng 22, 5900-5910, udp/161)."}
		}
		out[proto] = append(out[proto].([][2]int), [2]int{lo, hi})
	}
	return out, nil
}

// parseRange đọc "a" hoặc "a-b" trong 0…65535.
func parseRange(s string) (int, int, error) {
	loS, hiS, isRange := strings.Cut(s, "-")
	lo, err := strconv.Atoi(strings.TrimSpace(loS))
	hi := lo
	if err == nil && isRange {
		hi, err = strconv.Atoi(strings.TrimSpace(hiS))
	}
	if err != nil || lo < 0 || hi > 65535 || lo > hi {
		return 0, 0, fmt.Errorf("sai dải")
	}
	return lo, hi, nil
}

// splitList tách chuỗi theo dấu phẩy, bỏ phần tử rỗng.
func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// applyTunnel ghi tunnel.controlled {ranges, ifaces} từ chuỗi; giữ các khoá khác của tunnel.
func applyTunnel(m map[string]any, s string) error {
	tun, _ := m["tunnel"].(map[string]any)
	if tun == nil {
		tun = map[string]any{}
	}
	ranges, ifaces := []string{}, []string{}
	for _, tok := range splitList(s) {
		if pf, err := netip.ParsePrefix(tok); err == nil {
			ranges = append(ranges, pf.String())
		} else if ifaceRe.MatchString(tok) && !looksNumeric(tok) {
			ifaces = append(ifaces, tok)
		} else {
			return &FieldError{"tunnel_controlled", "Phần tử không phải CIDR hoặc tên interface: '" + tok + "'."}
		}
	}
	if len(ranges)+len(ifaces) == 0 {
		delete(tun, "controlled")
	} else {
		tun["controlled"] = map[string]any{"ranges": ranges, "ifaces": ifaces}
	}
	m["tunnel"] = tun
	return nil
}

// looksNumeric cho biết chuỗi chỉ gồm chữ số, '.' và ':' (giống địa chỉ IP sai, không phải tên interface).
func looksNumeric(s string) bool {
	return strings.Trim(s, "0123456789.:") == ""
}

// applyNumbers ghi thresholds và scoring.
func applyNumbers(m map[string]any, c Content) {
	th, _ := m["thresholds"].(map[string]any)
	if th == nil {
		th = map[string]any{}
	}
	th["pub_wide_prefix"], th["broad_prefix"] = c.Thresholds.PubWidePrefix, c.Thresholds.BroadPrefix
	th["broad_iprange"], th["max_ports_per_source"] = c.Thresholds.BroadIPRange, c.Thresholds.MaxPortsPerSource
	th["stale_snapshot_hours"] = c.Thresholds.StaleSnapshotHours
	m["thresholds"] = th
	m["scoring"] = map[string]any{
		"weights": map[string]any{"Critical": c.Weights.Critical, "High": c.Weights.High, "Medium": c.Weights.Medium, "Low": c.Weights.Low, "Info": c.Weights.Info},
		"bands":   map[string]any{"medium_min": c.Bands.MediumMin, "high_min": c.Bands.HighMin, "critical_min": c.Bands.CriticalMin},
	}
}
