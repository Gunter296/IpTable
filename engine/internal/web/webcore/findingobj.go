package webcore

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"itablev2/engine/internal/web/server"
)

// EvidenceObj là một mục evidence trả cho frontend (D-111: data quyết định cách trình bày).
type EvidenceObj struct {
	Role  string         `json:"role"`
	Label string         `json:"label"`
	Data  map[string]any `json:"data"`
}

// SecondaryObj là finding phụ gắn vào finding chính.
type SecondaryObj struct {
	Key      string `json:"key"`
	Policy   string `json:"policy"`
	Severity string `json:"severity"`
	Summary  string `json:"summary"`
}

// HistoryObj là dải lịch sử 8 ô và ≤3 sự kiện.
type HistoryObj struct {
	Cells  []string       `json:"cells"`
	Events []HistoryEvent `json:"events"`
}

// HistoryEvent là một sự kiện vòng đời.
type HistoryEvent struct {
	At   string `json:"at"`
	Text string `json:"text"`
}

// FindingObj là đối tượng finding đầy đủ chi tiết (danh sách không cần gọi endpoint riêng).
type FindingObj struct {
	Key         string         `json:"key"`
	Host        string         `json:"host"`
	IP          string         `json:"ip"`
	Service     string         `json:"service,omitempty"` // nhãn service của IP host theo danh bạ; trống nếu không có
	Policy      string         `json:"policy"`
	Severity    string         `json:"severity"`
	Group       string         `json:"group"`
	Subject     string         `json:"subject"`
	Title       string         `json:"title"`
	RuleFP      string         `json:"rule_fp"`
	ShadowerFP  string         `json:"shadower_fp,omitempty"`
	Lifecycle   string         `json:"lifecycle"`
	OpenBatches int            `json:"open_batches"`
	Whitelisted bool           `json:"whitelisted"`
	PastNote    *string        `json:"past_note"`
	Evidence    []EvidenceObj  `json:"evidence"`
	Secondary   []SecondaryObj `json:"secondary"`
	History     HistoryObj     `json:"history"`

	ServerID int64 `json:"-"`
	runID    int64
}

// FindingFilter là bộ lọc danh sách finding.
type FindingFilter struct {
	Severity, Policy, Group, Lifecycle, Host string
	ShowWhitelisted                          bool
	ServerID                                 int64
	RuleFP                                   string
	Keys                                     []string
	Limit, Offset                            int
}

const findingSQL = `
WITH b8 AS (SELECT batch_id, completed_at FROM ingest_batch WHERE status='completed' AND completed_at <= $2::timestamptz
            ORDER BY completed_at DESC LIMIT 8),
base AS (
  SELECT bof.server_id, bof.finding_key, bof.last_run_id, f.policy_code, coalesce(f.severity,'') AS severity, coalesce(f.message,'') AS message,
         coalesce(f.subject,'{}'::jsonb) AS subject, coalesce(f.evidence,'[]'::jsonb) AS evidence, coalesce(d."group",'') AS grp,
         coalesce(nullif(s.dcim_name,''), host(s.ip)) AS host, host(s.ip) AS ip,
         EXISTS (SELECT 1 FROM finding_exception e WHERE e.server_id=bof.server_id AND e.finding_key=bof.finding_key
                 AND e.revoked_at IS NULL AND e.expires_at >= ($2::timestamptz)::date) AS wl,
         (SELECT array_agg(EXISTS (SELECT 1 FROM batch_open_finding x WHERE x.batch_id=b8.batch_id AND x.server_id=bof.server_id
                 AND x.finding_key=bof.finding_key) ORDER BY b8.completed_at) FROM b8) AS hist,
         fs.first_seen, fs.resolved_at, coalesce(fs.reopen_count,0) AS reopen
  FROM batch_open_finding bof
  JOIN finding f ON f.run_id=bof.last_run_id AND f.finding_key=bof.finding_key
  JOIN server s ON s.server_id=bof.server_id
  LEFT JOIN policy_def d ON d.policy_code=f.policy_code
  LEFT JOIN finding_state fs ON fs.server_id=bof.server_id AND fs.finding_key=bof.finding_key
  WHERE bof.batch_id=$1::text AND (f."primary" IS NOT FALSE)
)`

// ListFindings trả finding đủ chi tiết của đợt theo bộ lọc và tổng số (trước phân trang).
func (s *Store) ListFindings(ctx context.Context, b Batch, f FindingFilter) ([]FindingObj, int, error) {
	args := []any{b.ID, b.Completed}
	var conds []string
	add := func(c string, v any) {
		args = append(args, v)
		conds = append(conds, strings.ReplaceAll(c, "?", fmt.Sprintf("$%d", len(args))))
	}
	if f.Severity != "" {
		add("lower(severity) = lower(?)", f.Severity)
	}
	if f.Policy != "" {
		add("policy_code = ?", f.Policy)
	}
	if f.Group != "" {
		add("grp = ?", f.Group)
	}
	if f.ServerID > 0 {
		add("server_id = ?", f.ServerID)
	}
	if f.RuleFP != "" {
		add("subject->'rule'->>'fingerprint' = ?", f.RuleFP)
	}
	if f.Host != "" {
		add("(host ILIKE ? OR ip ILIKE ? OR message ILIKE ?)", "%"+escapeLike(f.Host)+"%")
	}
	if len(f.Keys) > 0 {
		add("finding_key = ANY(?)", f.Keys)
	}
	if !f.ShowWhitelisted {
		conds = append(conds, "NOT wl")
	}
	where := ""
	if len(conds) > 0 {
		where = " WHERE " + strings.Join(conds, " AND ")
	}
	// Không lọc vòng đời: đếm và phân trang ngay trong SQL (D-280) thay vì tải mọi finding của đợt về Go
	// (đợt 500 server có hàng trăm nghìn finding, tải hết mất ~10 giây cho mỗi trang).
	if f.Lifecycle == "" && f.Limit > 0 {
		var total int
		if err := s.Pool.QueryRow(ctx, findingKeysSQL+` SELECT count(*) FROM keys`+where, args...).Scan(&total); err != nil {
			return nil, 0, err
		}
		pargs := append(append([]any{}, args...), f.Limit, f.Offset)
		// Chọn khoá của trang trước (chỉ cột sắp xếp, rẻ), rồi mới tính evidence/lịch sử cho đúng các dòng của trang.
		q := findingSQL + `,` + strings.TrimPrefix(findingKeysSQL, "WITH") + fmt.Sprintf(`, pg AS MATERIALIZED (SELECT server_id, finding_key FROM keys%s%s LIMIT $%d OFFSET $%d), paged AS (`,
			where, findingOrder, len(pargs)-1, len(pargs)) + pagedBody + `) SELECT * FROM paged` + findingOrder
		rows, err := s.scanFindings(ctx, b, q, pargs)
		if err != nil {
			return nil, 0, err
		}
		if err := s.fillSecondary(ctx, rows); err != nil {
			return nil, 0, err
		}
		s.fillServices(ctx, rows)
		return rows, total, nil
	}
	rows, err := s.queryFindings(ctx, b, where+findingOrder, args)
	if err != nil {
		return nil, 0, err
	}
	if f.Lifecycle != "" {
		kept := rows[:0]
		for _, r := range rows {
			if r.Lifecycle == f.Lifecycle || (f.Lifecycle == "open" && strings.HasPrefix(r.Lifecycle, "open_")) {
				kept = append(kept, r)
			}
		}
		rows = kept
	}
	total := len(rows)
	if f.Limit > 0 {
		rows = pageSlice(rows, f.Offset, f.Limit)
	}
	if err := s.fillSecondary(ctx, rows); err != nil {
		return nil, 0, err
	}
	s.fillServices(ctx, rows)
	return rows, total, nil
}

// pageSlice cắt trang an toàn.
func pageSlice(rows []FindingObj, off, lim int) []FindingObj {
	if off >= len(rows) {
		return []FindingObj{}
	}
	end := off + lim
	if end > len(rows) {
		end = len(rows)
	}
	return rows[off:end]
}

// findingOrder xếp finding nặng → nhẹ rồi theo host, khoá (trước đây sắp trong Go sau khi tải hết).
const findingOrder = ` ORDER BY CASE lower(severity) WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 WHEN 'info' THEN 4 ELSE 5 END, host, finding_key`

// findingKeysSQL là bản rút gọn của base (cùng tên cột dùng để lọc/sắp) để đếm và chọn trang (D-280): không tính lịch sử,
// ngoại lệ dạng anti-join thay vì EXISTS theo từng dòng (EXISTS làm planner ước lượng sai và chọn nested loop ~8 giây ở 275k finding).
const findingKeysSQL = `WITH keys AS (
  SELECT bof.server_id, bof.finding_key, f.policy_code, coalesce(f.severity,'') AS severity, coalesce(f.message,'') AS message,
         coalesce(f.subject,'{}'::jsonb) AS subject, coalesce(d."group",'') AS grp,
         coalesce(nullif(s.dcim_name,''), host(s.ip)) AS host, host(s.ip) AS ip, (ex.server_id IS NOT NULL) AS wl
  FROM batch_open_finding bof
  JOIN finding f ON f.run_id=bof.last_run_id AND f.finding_key=bof.finding_key
  JOIN server s ON s.server_id=bof.server_id
  LEFT JOIN policy_def d ON d.policy_code=f.policy_code
  LEFT JOIN (SELECT DISTINCT server_id, finding_key FROM finding_exception
             WHERE revoked_at IS NULL AND expires_at >= ($2::timestamptz)::date) ex
         ON ex.server_id=bof.server_id AND ex.finding_key=bof.finding_key
  WHERE bof.batch_id=$1::text AND (f."primary" IS NOT FALSE)
)`

// pagedBody là thân CTE base giới hạn vào các khoá của trang (CTE pg) để chỉ tính lịch sử/ngoại lệ cho các dòng đó.
var pagedBody = func() string {
	body := findingSQL[strings.Index(findingSQL, "base AS (")+len("base AS ("):]
	body = strings.TrimSuffix(strings.TrimSpace(body), ")")
	return strings.Replace(body, `WHERE bof.batch_id=$1::text`, `WHERE bof.batch_id=$1::text AND (bof.server_id, bof.finding_key) IN (SELECT server_id, finding_key FROM pg)`, 1)
}()

// queryFindings chạy findingSQL với điều kiện/thứ tự `tail` và dựng FindingObj (chưa có secondary).
func (s *Store) queryFindings(ctx context.Context, b Batch, tail string, args []any) ([]FindingObj, error) {
	return s.scanFindings(ctx, b, findingSQL+` SELECT * FROM base`+tail, args)
}

// scanFindings chạy câu SQL trả đúng cột của base và dựng FindingObj.
func (s *Store) scanFindings(ctx context.Context, b Batch, sql string, args []any) ([]FindingObj, error) {
	rows, err := s.Pool.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []FindingObj{}
	for rows.Next() {
		var (
			sid, runID              int64
			key, pol, sev, msg, grp string
			host, ip                string
			subj, ev                []byte
			wl                      bool
			hist                    []bool
			first, resolved         *time.Time
			reopen                  int
		)
		if err := rows.Scan(&sid, &key, &runID, &pol, &sev, &msg, &subj, &ev, &grp, &host, &ip, &wl, &hist, &first, &resolved, &reopen); err != nil {
			return nil, err
		}
		fo := buildFinding(b, sid, key, pol, sev, msg, grp, host, ip, subj, ev, wl, hist, first, resolved, reopen)
		fo.runID = runID
		out = append(out, fo)
	}
	return out, rows.Err()
}

// buildFinding đổi dữ liệu thô thành FindingObj (evidence, lịch sử, vòng đời, ghi chú đợt cũ).
func buildFinding(b Batch, sid int64, key, pol, sev, msg, grp, host, ip string, subj, ev []byte, wl bool, hist []bool,
	first, resolved *time.Time, reopen int) FindingObj {
	fr := FindingRow{Key: key, Policy: pol, Severity: sev, Message: msg, Group: grp}
	_ = json.Unmarshal(subj, &fr.Subject)
	_ = json.Unmarshal(ev, &fr.Evidence)
	o := FindingObj{Key: key, Host: host, IP: ip, Policy: pol, Severity: Title(sev), Group: grp, Title: msg, Whitelisted: wl,
		ServerID: sid, Subject: subjectText(fr.Subject), Secondary: []SecondaryObj{}}
	o.RuleFP, _, _ = fr.SubjectRule()
	if cr := fr.CoverRules(); len(cr) > 0 {
		o.ShadowerFP, _ = cr[0]["fingerprint"].(string)
	}
	o.Evidence = evidenceObjs(fr.Evidence)
	o.History, o.OpenBatches, o.Lifecycle = historyOf(hist, first, resolved, reopen)
	if !b.IsLatest {
		n := "Đang xem đợt cũ: trạng thái hiện tại của finding có thể đã khác (D-116)."
		o.PastNote = &n
	}
	return o
}

// SubjectText là subjectText dùng từ gói khác (nhóm rule che).
func SubjectText(s map[string]any) string { return subjectText(s) }

// subjectText viết gọn subject: table:chain#pos, table:chain, listen proto/port...
func subjectText(s map[string]any) string {
	scope, _ := s["scope"].(string)
	if r, ok := s["rule"].(map[string]any); ok && scope == "rule" {
		pos := 0
		if n, ok := r["position"].(float64); ok {
			pos = int(n)
		}
		return fmt.Sprintf("%v:%v#%d", r["table"], r["chain"], pos)
	}
	switch scope {
	case "chain":
		return fmt.Sprintf("%v:%v", s["table"], s["chain"])
	case "listen", "exposure":
		return fmt.Sprintf("%v/%v", s["proto"], s["port"])
	}
	return "host"
}

// evidenceObjs đổi evidence của Engine sang dạng frontend; khoá data giữ nguyên, thiếu thì suy từ rule.
func evidenceObjs(in []map[string]any) []EvidenceObj {
	out := make([]EvidenceObj, 0, len(in))
	for _, e := range in {
		o := EvidenceObj{Data: map[string]any{}}
		o.Role, _ = e["role"].(string)
		if o.Role == "" {
			o.Role, _ = e["kind"].(string)
		}
		o.Label, _ = e["detail"].(string)
		if d, ok := e["data"].(map[string]any); ok {
			o.Data = d
		}
		if r, ok := e["rule"].(map[string]any); ok && len(o.Data) == 0 {
			o.Data = map[string]any{"step": r["position"], "key": r["fingerprint"]}
		}
		out = append(out, o)
	}
	return out
}

// historyOf tính 8 ô lịch sử, số đợt mở liên tiếp, nhãn vòng đời và ≤3 sự kiện.
func historyOf(hist []bool, first, resolved *time.Time, reopen int) (HistoryObj, int, string) {
	cells := make([]string, 8)
	for i := range cells {
		cells[i] = "closed"
	}
	off := 8 - len(hist)
	streak, earlier := 0, false
	for i, h := range hist {
		if h {
			cells[off+i] = "open"
		}
	}
	for i := len(hist) - 1; i >= 0 && hist[i]; i-- {
		streak++
	}
	for i := 0; i < len(hist)-streak; i++ {
		earlier = earlier || hist[i]
	}
	life := fmt.Sprintf("open_%d", streak)
	switch {
	case streak == 1 && !earlier && reopen == 0:
		life = "new"
	case streak == 1 && (earlier || reopen > 0):
		life = "recurring"
	}
	h := HistoryObj{Cells: cells, Events: []HistoryEvent{}}
	if first != nil {
		h.Events = append(h.Events, HistoryEvent{At: server.DisplayTime(*first), Text: "Phát hiện lần đầu"})
	}
	if reopen > 0 {
		h.Events = append(h.Events, HistoryEvent{Text: fmt.Sprintf("Mở lại %d lần", reopen)})
	}
	if resolved != nil {
		h.Events = append(h.Events, HistoryEvent{At: server.DisplayTime(*resolved), Text: "Đã giải quyết"})
	}
	return h, streak, life
}

// fillSecondary gắn finding phụ (primary_key = key của finding chính) vào từng finding.
func (s *Store) fillSecondary(ctx context.Context, rows []FindingObj) error {
	for i := range rows {
		r := &rows[i]
		q, err := s.Pool.Query(ctx, `SELECT finding_key, policy_code, coalesce(severity,''), coalesce(message,'') FROM finding
			WHERE run_id=$1 AND primary_key=$2 ORDER BY finding_key`, r.runID, r.Key)
		if err != nil {
			return err
		}
		for q.Next() {
			var x SecondaryObj
			if err := q.Scan(&x.Key, &x.Policy, &x.Severity, &x.Summary); err != nil {
				q.Close()
				return err
			}
			x.Severity = Title(x.Severity)
			r.Secondary = append(r.Secondary, x)
		}
		q.Close()
	}
	return nil
}

// fillServices gắn nhãn service (theo IP host) vào các finding; lỗi tra danh bạ thì bỏ qua, không làm hỏng danh sách.
func (s *Store) fillServices(ctx context.Context, rows []FindingObj) {
	ips := make([]string, len(rows))
	for i, r := range rows {
		ips[i] = r.IP
	}
	m, err := s.ServiceLabels(ctx, ips)
	if err != nil {
		return
	}
	for i := range rows {
		rows[i].Service = m[rows[i].IP]
	}
}
