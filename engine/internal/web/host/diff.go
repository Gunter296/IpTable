package host

import (
	"context"
	"fmt"
	"sort"

	"itablev2/engine/internal/web/webcore"
)

// DiffItem là một thay đổi trong So sánh snapshot.
type DiffItem struct {
	Op   string `json:"op"`
	Key  string `json:"key"`
	Old  string `json:"old,omitempty"`
	New  string `json:"new,omitempty"`
	Kind string `json:"kind,omitempty"`
}

// DiffGroup là một nhóm thay đổi.
type DiffGroup struct {
	Name  string     `json:"name"`
	Items []DiffItem `json:"items"`
}

// GroupNames là thứ tự nhóm theo D-199 (+ Findings).
var GroupNames = []string{"Rules", "Mạng", "Dịch vụ", "Container", "Tài khoản & truy cập", "Duy trì & hoạt động", "Findings"}

// keyed là bảng khoá → giá trị hiển thị.
type keyed map[string]string

// diffKeyed so hai bảng khoá; thêm '+', bớt '-', đổi giá trị '~'.
func diffKeyed(a, b keyed) []DiffItem {
	var out []DiffItem
	for k, nv := range b {
		ov, ok := a[k]
		switch {
		case !ok:
			out = append(out, DiffItem{Op: "+", Key: k, New: nv})
		case ov != nv:
			out = append(out, DiffItem{Op: "~", Key: k, Old: ov, New: nv})
		}
	}
	for k, ov := range a {
		if _, ok := b[k]; !ok {
			out = append(out, DiffItem{Op: "-", Key: k, Old: ov})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Key != out[j].Key {
			return out[i].Key < out[j].Key
		}
		return out[i].Op < out[j].Op
	})
	return out
}

// loadKeyed chạy SQL trả (khoá, giá trị) tại snapshot và gom thành keyed.
func loadKeyed(ctx context.Context, c *webcore.Store, sql string, serverID int64, si SnapInfo, prefix string) (keyed, error) {
	rows, err := c.Pool.Query(ctx, sql, serverID, si.CollectedAt, si.ManifestID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	m := keyed{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return nil, err
		}
		m[prefix+k] = v
	}
	return m, rows.Err()
}

// diffSources định nghĩa nguồn dữ liệu của từng nhóm (không gồm Rules và Findings).
var diffSources = map[string][]struct{ prefix, sql string }{
	"Mạng": {
		{"iface ", `SELECT name, coalesce(state,'')||' '||coalesce(addrs::text,'') FROM net_interface WHERE ` + t2Scope},
		{"listen ", `SELECT proto||'/'||port::text||' '||host(bind_addr), coalesce(process,'') FROM listen_seen WHERE ` + t3Scope},
		{"route ", `SELECT coalesce(family,'')||' '||coalesce(table_name,'')||' '||coalesce(dst,''), coalesce(gateway,'')||' '||coalesce(dev,'') FROM route WHERE ` + t2Scope},
	},
	"Dịch vụ": {
		{"unit ", `SELECT unit, coalesce(active,'')||'/'||coalesce(enabled,'') FROM systemd_unit WHERE ` + t3Scope},
		{"pkg ", `SELECT name||'.'||arch, version FROM package WHERE ` + t3Scope},
	},
	"Container": {
		{"", `SELECT container_id, coalesce(name,'')||' '||coalesce(port_bindings::text,'') FROM docker_container WHERE ` + t3Scope},
	},
	"Tài khoản & truy cập": {
		{"user ", `SELECT name, coalesce(uid::text,'')||' '||coalesce(shell,'')||' '||coalesce(groups::text,'') FROM local_user WHERE ` + t3Scope},
		{"ssh_key ", `SELECT "user"||'|'||file||'|'||fingerprint, coalesce(key_type,'') FROM ssh_key WHERE ` + t3Scope},
		{"sudo ", `SELECT source||'|'||principal||'|'||rule, coalesce(nopasswd::text,'') FROM sudo_rule WHERE ` + t3Scope},
	},
	"Duy trì & hoạt động": {
		{"cron ", `SELECT source_file||'|'||owner||'|'||schedule||'|'||command, '' FROM cron_entry WHERE ` + t3Scope},
		{"persist ", `SELECT kind||'|'||path, detail FROM persistence_item WHERE ` + t3Scope},
	},
}

// groupDiff tính diff của một nhóm nguồn thường.
func groupDiff(ctx context.Context, c *webcore.Store, name string, serverID int64, from, to SnapInfo) ([]DiffItem, error) {
	a, b := keyed{}, keyed{}
	for _, src := range diffSources[name] {
		ma, err := loadKeyed(ctx, c, src.sql, serverID, from, src.prefix)
		if err != nil {
			return nil, err
		}
		mb, err := loadKeyed(ctx, c, src.sql, serverID, to, src.prefix)
		if err != nil {
			return nil, err
		}
		for k, v := range ma {
			a[k] = v
		}
		for k, v := range mb {
			b[k] = v
		}
	}
	return diffKeyed(a, b), nil
}

// ruleDiff so rule theo (table:chain, fingerprint, occurrence); chỉ đổi vị trí → '~' kind position.
func ruleDiff(ctx context.Context, c *webcore.Store, host string, serverID int64, from, to SnapInfo) ([]DiffItem, error) {
	ra, err := c.SnapshotRules(ctx, host, serverID, from.SnapshotID, from.CollectedAt)
	if err != nil {
		return nil, err
	}
	rb, err := c.SnapshotRules(ctx, host, serverID, to.SnapshotID, to.CollectedAt)
	if err != nil {
		return nil, err
	}
	key := func(r *webcore.RuleObj) string {
		return fmt.Sprintf("%s:%s %s#%d", r.Table, r.Chain, r.FP, r.Occurrence)
	}
	ma, mb := map[string]*webcore.RuleObj{}, map[string]*webcore.RuleObj{}
	for _, r := range ra {
		ma[key(r)] = r
	}
	for _, r := range rb {
		mb[key(r)] = r
	}
	var out []DiffItem
	for k, n := range mb {
		o, ok := ma[k]
		switch {
		case !ok:
			out = append(out, DiffItem{Op: "+", Key: k, New: n.Raw})
		case o.Pos != n.Pos:
			out = append(out, DiffItem{Op: "~", Key: k, Old: fmt.Sprintf("#%d", o.Pos), New: fmt.Sprintf("#%d", n.Pos), Kind: "position"})
		}
	}
	for k, o := range ma {
		if _, ok := mb[k]; !ok {
			out = append(out, DiffItem{Op: "-", Key: k, Old: o.Raw})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

// findingDiff so finding giữa hai snapshot theo finding_key (đổi severity → '~').
func findingDiff(ctx context.Context, c *webcore.Store, from, to SnapInfo) ([]DiffItem, error) {
	load := func(si SnapInfo) (keyed, error) {
		run, err := c.RunFor(ctx, si.SnapshotID)
		if err != nil || run == 0 {
			return keyed{}, err
		}
		fs, err := c.RunFindings(ctx, run)
		m := keyed{}
		for _, f := range fs {
			m[f.Policy+" "+f.Key] = f.Severity
		}
		return m, err
	}
	a, err := load(from)
	if err != nil {
		return nil, err
	}
	b, err := load(to)
	if err != nil {
		return nil, err
	}
	return diffKeyed(a, b), nil
}

// Diff dựng toàn bộ phản hồi so sánh: summary (đủ nhóm, 0 nếu không đổi) và groups.
func Diff(ctx context.Context, c *webcore.Store, host string, serverID int64, from, to SnapInfo) (map[string]any, error) {
	summary := map[string]map[string]int{}
	groups := []DiffGroup{}
	for _, name := range GroupNames {
		var items []DiffItem
		var err error
		switch name {
		case "Rules":
			items, err = ruleDiff(ctx, c, host, serverID, from, to)
		case "Findings":
			items, err = findingDiff(ctx, c, from, to)
		default:
			items, err = groupDiff(ctx, c, name, serverID, from, to)
		}
		if err != nil {
			return nil, err
		}
		s := map[string]int{"added": 0, "removed": 0, "changed": 0}
		for _, it := range items {
			s[map[string]string{"+": "added", "-": "removed", "~": "changed"}[it.Op]]++
		}
		summary[name] = s
		if items == nil {
			items = []DiffItem{}
		}
		groups = append(groups, DiffGroup{Name: name, Items: items})
	}
	return map[string]any{"from": from.ID, "to": to.ID, "summary": summary, "groups": groups}, nil
}
