package webcore

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// RuleRef là tham chiếu rule che.
type RuleRef struct {
	FP    string `json:"fp"`
	Chain string `json:"chain"`
	Raw   string `json:"raw"`
}

// RuleObj là đối tượng rule của frontend (Task 6).
type RuleObj struct {
	FP            string    `json:"fp"`
	Host          string    `json:"host"`
	Table         string    `json:"table"`
	Chain         string    `json:"chain"`
	Pos           int       `json:"pos"`
	Raw           string    `json:"raw"`
	Understood    string    `json:"understood"`
	Action        string    `json:"action"`
	Severity      *string   `json:"severity"`
	Policy        *string   `json:"policy"`
	Packets       int64     `json:"packets"`
	Bytes         int64     `json:"bytes"`
	Ports         []string  `json:"ports"`
	Src           string    `json:"src"`
	Dst           string    `json:"dst"`
	Proto         string    `json:"proto"`
	Origin        string    `json:"origin"`
	DisablesCount int       `json:"disables_count"`
	ShadowedBy    []RuleRef `json:"shadowed_by"`
	JumpPath      []string  `json:"jump_path"`

	Family     string   `json:"-"`
	Occurrence int      `json:"-"`
	Group      string   `json:"-"`
	Findings   []string `json:"-"` // khoá finding gắn với rule
	rank       int
}

// RuleFilter lọc khi đọc rule của snapshot.
type RuleFilter struct {
	FP string
}

const ruleSQL = `SELECT c.family, c.table_name, c.chain_name, coalesce(c.builtin,false), r.position, coalesce(r.raw,''),
	coalesce(r.fingerprint,''), coalesce(r.occurrence,1), coalesce(r.origin_tag,''), coalesce(r.verdict_kind,''),
	coalesce(r.verdict_target,''), coalesce(r.proto,''), coalesce(array_to_string(r.src,','),''), coalesce(r.src_neg,false),
	coalesce(array_to_string(r.dst,','),''), coalesce(r.dst_neg,false), coalesce(r.dport::text,''),
	coalesce(r.match_precision,''), coalesce(r.in_if,''), coalesce(r.out_if,'')
	FROM manifest_section ms JOIN fw_chain c ON c.version_id=ms.version_id JOIN fw_rule r ON r.chain_id=c.chain_id
	WHERE ms.manifest_id=$1 ORDER BY c.family, c.table_name, c.chain_name, r.position`

// SnapshotRules dựng danh sách RuleObj của một snapshot (kèm severity/policy từ finding và counter).
func (s *Store) SnapshotRules(ctx context.Context, host string, serverID, snapID int64, collected time.Time) ([]*RuleObj, error) {
	var manifest *int64
	if err := s.Pool.QueryRow(ctx, `SELECT manifest_id FROM snapshot WHERE snapshot_id=$1`, snapID).Scan(&manifest); err != nil || manifest == nil {
		return []*RuleObj{}, nil
	}
	rows, err := s.Pool.Query(ctx, ruleSQL, *manifest)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*RuleObj
	var jumps []jumpEdge
	var builtin = map[string]bool{}
	for rows.Next() {
		o, je, bi, err := scanRule(rows, host)
		if err != nil {
			return nil, err
		}
		out = append(out, o)
		if je.target != "" {
			jumps = append(jumps, je)
		}
		if bi {
			builtin[o.Family+"|"+o.Table+"|"+o.Chain] = true
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	paths := jumpPaths(out, jumps, builtin)
	if err := s.attachActivity(ctx, serverID, collected, out); err != nil {
		return nil, err
	}
	if err := s.attachFindings(ctx, snapID, out); err != nil {
		return nil, err
	}
	for _, o := range out {
		o.JumpPath = paths[o.Family+"|"+o.Table+"|"+o.Chain]
	}
	return out, nil
}

// jumpEdge là lệnh jump từ chain nguồn sang chain đích.
type jumpEdge struct{ from, target, family, table string }

// scanRule đọc một dòng ruleSQL thành RuleObj.
func scanRule(rows interface{ Scan(...any) error }, host string) (*RuleObj, jumpEdge, bool, error) {
	var o RuleObj
	var builtin, srcNeg, dstNeg bool
	var vk, vt, src, dst, dport, prec, inIf, outIf string
	if err := rows.Scan(&o.Family, &o.Table, &o.Chain, &builtin, &o.Pos, &o.Raw, &o.FP, &o.Occurrence, &o.Origin, &vk, &vt, &o.Proto,
		&src, &srcNeg, &dst, &dstNeg, &dport, &prec, &inIf, &outIf); err != nil {
		return nil, jumpEdge{}, false, err
	}
	o.Host = host
	o.Action = strings.ToUpper(vk)
	if vt != "" && vk == "jump" {
		o.Action = "JUMP"
	}
	o.Src, o.Dst = cidrText(src, srcNeg), cidrText(dst, dstNeg)
	o.Ports = parsePorts(dport)
	o.Understood = understand(o, vt, prec)
	o.ShadowedBy, o.JumpPath = []RuleRef{}, []string{}
	var je jumpEdge
	if vk == "jump" && vt != "" {
		je = jumpEdge{from: o.Family + "|" + o.Table + "|" + o.Chain, target: o.Family + "|" + o.Table + "|" + vt}
	}
	return &o, je, builtin, nil
}

// cidrText hiển thị danh sách CIDR ("any" nếu rỗng, tiền tố ! nếu phủ định).
func cidrText(v string, neg bool) string {
	if v == "" {
		return "any"
	}
	if neg {
		return "!" + v
	}
	return v
}

var rangeRe = regexp.MustCompile(`\[(\d+),(\d+)\)`)

// parsePorts đổi int4multirange dạng "{[22,23),[80,90)}" thành ["22","80-89"].
func parsePorts(s string) []string {
	out := []string{}
	for _, m := range rangeRe.FindAllStringSubmatch(s, -1) {
		var lo, hi int
		fmt.Sscan(m[1], &lo)
		fmt.Sscan(m[2], &hi)
		hi--
		if hi <= lo {
			out = append(out, fmt.Sprint(lo))
		} else {
			out = append(out, fmt.Sprintf("%d-%d", lo, hi))
		}
	}
	return out
}

// understand tạo câu "Đã hiểu thành" từ các trường đã phân tích.
func understand(o RuleObj, target, prec string) string {
	var b strings.Builder
	b.WriteString(o.Action)
	if target != "" {
		b.WriteString(" → " + target)
	}
	if o.Proto != "" {
		b.WriteString(" " + o.Proto)
	}
	if o.Src != "any" {
		b.WriteString(" từ " + o.Src)
	}
	if o.Dst != "any" {
		b.WriteString(" tới " + o.Dst)
	}
	if len(o.Ports) > 0 {
		b.WriteString(" cổng " + strings.Join(o.Ports, ","))
	}
	if prec != "" && prec != "exact" {
		b.WriteString(" (khớp " + prec + ")")
	}
	return b.String()
}

// jumpPaths tính đường jump từ base chain tới mỗi chain ("table:chain" nối nhau) bằng BFS.
func jumpPaths(rules []*RuleObj, jumps []jumpEdge, builtin map[string]bool) map[string][]string {
	label := func(k string) string {
		p := strings.SplitN(k, "|", 3)
		return p[1] + ":" + p[2]
	}
	paths := map[string][]string{}
	queue := []string{}
	for k := range builtin {
		paths[k] = []string{label(k)}
		queue = append(queue, k)
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, j := range jumps {
			if j.from != cur {
				continue
			}
			if _, seen := paths[j.target]; !seen {
				paths[j.target] = append(append([]string{}, paths[cur]...), label(j.target))
				queue = append(queue, j.target)
			}
		}
	}
	return paths
}

// attachActivity gắn counter packets từ fw_rule_activity (bytes không lưu trong DB → 0, D-237).
func (s *Store) attachActivity(ctx context.Context, serverID int64, at time.Time, rules []*RuleObj) error {
	rows, err := s.Pool.Query(ctx, `SELECT rule_key, coalesce(last_pkts,0) FROM fw_rule_activity
		WHERE server_id=$1 AND valid_from <= $2 AND (valid_to IS NULL OR valid_to > $2)`, serverID, at)
	if err != nil {
		return err
	}
	defer rows.Close()
	pk := map[string]int64{}
	for rows.Next() {
		var k string
		var n int64
		if err := rows.Scan(&k, &n); err != nil {
			return err
		}
		pk[k] = n
	}
	for _, r := range rules {
		r.Packets = pk[fmt.Sprintf("%s|%s|%s|%s|%d", r.Family, r.Table, r.Chain, r.FP, r.Occurrence)]
	}
	return rows.Err()
}

// attachFindings gắn severity/policy cao nhất, rule che và disables_count từ finding của snapshot.
func (s *Store) attachFindings(ctx context.Context, snapID int64, rules []*RuleObj) error {
	run, err := s.RunFor(ctx, snapID)
	if err != nil || run == 0 {
		return err
	}
	fs, err := s.RunFindings(ctx, run)
	if err != nil {
		return err
	}
	byKey := map[string]*RuleObj{}
	for _, r := range rules {
		byKey[fmt.Sprintf("%s|%d", r.FP, r.Occurrence)] = r
	}
	for _, f := range fs {
		if fp, occ, ok := f.SubjectRule(); ok {
			if r := byKey[fmt.Sprintf("%s|%d", fp, occ)]; r != nil {
				applyFinding(r, f, byKey)
			}
		}
	}
	return nil
}

// applyFinding cập nhật RuleObj theo một finding trên rule đó.
func applyFinding(r *RuleObj, f FindingRow, byFP map[string]*RuleObj) {
	r.Findings = append(r.Findings, f.Key)
	if rk := SeverityRank[f.Severity]; rk > r.rank {
		sev, pol := Title(f.Severity), f.Policy
		r.Severity, r.Policy, r.rank, r.Group = &sev, &pol, rk, f.Group
	}
	for _, c := range f.CoverRules() {
		fp, _ := c["fingerprint"].(string)
		chain, _ := c["chain"].(string)
		raw, _ := c["raw"].(string)
		r.ShadowedBy = append(r.ShadowedBy, RuleRef{FP: fp, Chain: chain, Raw: raw})
		occ := 1
		if n, ok := c["occurrence"].(float64); ok {
			occ = int(n)
		}
		if cover := byFP[fmt.Sprintf("%s|%d", fp, occ)]; cover != nil {
			cover.DisablesCount++
		}
	}
}
