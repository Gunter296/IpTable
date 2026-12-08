package host

import (
	"context"
	"fmt"
	"strings"
	"time"

	"itablev2/engine/internal/web/webcore"
)

// Block là một bảng trong tab.
type Block struct {
	Title      string     `json:"title"`
	Columns    []string   `json:"columns"`
	Rows       [][]string `json:"rows"`
	Table      string     `json:"table,omitempty"`
	MaskedCols []int      `json:"masked_cols,omitempty"`
}

// blockDef mô tả một block sinh từ SQL (mọi cột trả về dạng text).
type blockDef struct {
	title string
	cols  []string
	sql   string
}

const (
	argsGuard = "($1::bigint IS NOT NULL AND $2::timestamptz IS NOT NULL AND $3::bigint IS NOT NULL)"
	t3Scope   = "server_id=$1 AND valid_from <= $2 AND (valid_to IS NULL OR valid_to > $2) AND " + argsGuard
	t2Scope   = "version_id IN (SELECT version_id FROM manifest_section WHERE manifest_id=$3 AND version_id IS NOT NULL) AND " + argsGuard
)

// tabDefs là bảng định nghĩa block của từng tab (ngoài rules, access, snapshots, parselog).
var tabDefs = map[string][]blockDef{
	"overview": {
		{"Hệ thống", []string{"Khoá", "Giá trị"}, `SELECT key, coalesce(value,'') FROM host_kv WHERE ` + t3Scope + ` ORDER BY section_code, key`},
	},
	"network": {
		{"Interface", []string{"Tên", "Trạng thái", "Loại", "Địa chỉ", "MAC", "MTU"},
			`SELECT name, coalesce(state,''), coalesce(kind,''), coalesce(addrs::text,''), coalesce(mac,''), coalesce(mtu::text,'') FROM net_interface WHERE ` + t2Scope + ` ORDER BY name`},
		{"Route", []string{"Family", "Bảng", "Đích", "Gateway", "Dev", "Metric"},
			`SELECT coalesce(family,''), coalesce(table_name,''), coalesce(dst,''), coalesce(gateway,''), coalesce(dev,''), coalesce(metric::text,'') FROM route WHERE ` + t2Scope + ` ORDER BY dst`},
		{"Cổng đang lắng nghe", []string{"Proto", "Bind", "Port", "Tiến trình", "User"},
			`SELECT proto, host(bind_addr), port::text, coalesce(process,''), coalesce("user",'') FROM listen_seen WHERE ` + t3Scope + ` ORDER BY port, proto`},
		{"Luồng kết nối", []string{"Proto", "Nguồn", "Đích", "Port", "Trạng thái"},
			`SELECT coalesce(proto,''), coalesce(host(src),''), coalesce(host(dst),''), coalesce(dport::text,''), coalesce(state,'') FROM flow_seen WHERE ` + t3Scope + ` ORDER BY dst, dport LIMIT 500`},
	},
	"services": {
		{"Dịch vụ systemd", []string{"Unit", "Active", "Sub", "Enabled"},
			`SELECT unit, coalesce(active,''), coalesce(sub,''), coalesce(enabled,'') FROM systemd_unit WHERE ` + t3Scope + ` ORDER BY unit LIMIT 1000`},
		{"Gói cài đặt", []string{"Tên", "Phiên bản", "Kiến trúc"},
			`SELECT name, version, arch FROM package WHERE ` + t3Scope + ` ORDER BY name LIMIT 1000`},
	},
	"containers": {
		{"Container", []string{"ID", "Tên", "Network", "IP", "Port publish"},
			`SELECT container_id, coalesce(name,''), coalesce(network_mode,''), coalesce(ips::text,''), coalesce(port_bindings::text,'') FROM docker_container WHERE ` + t3Scope + ` ORDER BY name`},
		{"Port được publish", []string{"Loại", "Proto", "Port", "Tham chiếu"},
			`SELECT coalesce(kind,''), coalesce(proto,''), coalesce(port::text,''), coalesce(ref_name,'') FROM exposure WHERE ` + t2Scope + ` ORDER BY port`},
	},
	"persistence": {
		{"Mục duy trì", []string{"Loại", "Đường dẫn", "Chi tiết"},
			`SELECT kind, path, detail FROM persistence_item WHERE ` + t3Scope + ` ORDER BY kind, path LIMIT 1000`},
		{"Cron", []string{"File", "Owner", "Lịch", "Lệnh"},
			`SELECT source_file, owner, schedule, command FROM cron_entry WHERE ` + t3Scope + ` ORDER BY source_file`},
		{"Tiến trình", []string{"Exe", "User", "Dòng lệnh"},
			`SELECT exe, coalesce("user",''), coalesce(cmdline,'') FROM process_seen WHERE ` + t3Scope + ` ORDER BY exe LIMIT 500`},
		{"Đăng nhập gần đây", []string{"User", "TTY", "Từ IP", "Thời điểm"},
			`SELECT "user", coalesce(tty,''), coalesce(host(from_ip),''), coalesce(login_at::text,'') FROM login_event WHERE ` + t3Scope + ` ORDER BY login_at DESC NULLS LAST LIMIT 200`},
		{"File thay đổi gần đây", []string{"Đường dẫn", "Mtime", "Owner", "Mode"},
			`SELECT path, coalesce(mtime::text,''), coalesce(owner,''), coalesce(mode,'') FROM recent_file WHERE ` + t3Scope + ` ORDER BY mtime DESC NULLS LAST LIMIT 200`},
	},
}

// ValidTab báo tên tab hợp lệ.
func ValidTab(t string) bool {
	switch t {
	case "rules", "overview", "network", "services", "containers", "access", "persistence", "snapshots", "parselog":
		return true
	}
	return false
}

// runBlock chạy một blockDef với (server, thời điểm, manifest) và trả Block.
func runBlock(ctx context.Context, c *webcore.Store, d blockDef, serverID int64, at time.Time, manifest int64) (Block, error) {
	rows, err := c.Pool.Query(ctx, d.sql, serverID, at, manifest)
	if err != nil {
		return Block{}, err
	}
	defer rows.Close()
	b := Block{Title: d.title, Columns: d.cols, Rows: [][]string{}}
	for rows.Next() {
		vals, err := rows.Values()
		if err != nil {
			return b, err
		}
		row := make([]string, len(vals))
		for i, v := range vals {
			row[i] = fmt.Sprint(v)
		}
		b.Rows = append(b.Rows, row)
	}
	return b, rows.Err()
}

// TabBlocks dựng các block của tab cho snapshot si (ngoài rules/snapshots).
func TabBlocks(ctx context.Context, c *webcore.Store, tab string, serverID int64, si SnapInfo) ([]Block, error) {
	switch tab {
	case "access":
		return accessBlocks(ctx, c, serverID, si)
	case "parselog":
		return parselogBlocks(ctx, c, si)
	}
	out := []Block{}
	for _, d := range tabDefs[tab] {
		b, err := runBlock(ctx, c, d, serverID, si.CollectedAt, si.ManifestID)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, nil
}

// accessBlocks dựng tab Tài khoản & truy cập; secret luôn bị che, cột ẩn cuối là khoá reveal.
func accessBlocks(ctx context.Context, c *webcore.Store, serverID int64, si SnapInfo) ([]Block, error) {
	out := []Block{}
	plain := []blockDef{
		{"Tài khoản cục bộ", []string{"Tên", "UID", "Shell", "Nhóm", "Số authorized_keys"},
			`SELECT name, coalesce(uid::text,''), coalesce(shell,''), coalesce(groups::text,''), coalesce(authkeys::text,'') FROM local_user WHERE ` + t3Scope + ` ORDER BY name`},
		{"Sudo", []string{"Nguồn", "Principal", "Quy tắc", "NOPASSWD"},
			`SELECT source, principal, rule, coalesce(nopasswd::text,'') FROM sudo_rule WHERE ` + t3Scope + ` ORDER BY principal`},
	}
	for _, d := range plain {
		b, err := runBlock(ctx, c, d, serverID, si.CollectedAt, si.ManifestID)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	keys, err := runBlock(ctx, c, blockDef{"Khoá SSH", []string{"User", "File", "Fingerprint"},
		`SELECT "user", file, fingerprint, 'ssh_key:' || row_id::text FROM ssh_key WHERE ` + t3Scope + ` ORDER BY "user", file`},
		serverID, si.CollectedAt, si.ManifestID)
	if err != nil {
		return nil, err
	}
	for _, r := range keys.Rows {
		r[2] = Mask(r[2])
	}
	keys.Table, keys.MaskedCols = "access_secrets", []int{2}
	return append(out, keys), nil
}

// parselogBlocks liệt kê section lỗi và dòng parse_deferred của snapshot.
func parselogBlocks(ctx context.Context, c *webcore.Store, si SnapInfo) ([]Block, error) {
	defs := []blockDef{
		{"Trạng thái section", []string{"Section", "Trạng thái"},
			`SELECT section_code, status FROM manifest_section WHERE manifest_id=$3 AND status <> 'ok' AND ` + argsGuard + ` ORDER BY section_code`},
		{"Dòng chưa hiểu", []string{"Bảng:chain", "Vị trí", "Lý do", "Nội dung"},
			`SELECT coalesce(table_chain,''), coalesce(position::text,''), reason, coalesce(raw,'') FROM parse_deferred WHERE ` +
				`version_id IN (SELECT version_id FROM manifest_section WHERE manifest_id=$3 AND version_id IS NOT NULL) AND ` + argsGuard + ` ORDER BY version_id, position`},
	}
	out := []Block{}
	for _, d := range defs {
		b, err := runBlock(ctx, c, d, 0, si.CollectedAt, si.ManifestID)
		if err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, nil
}

// snapshotBlock dựng tab Snapshots từ danh sách snapshot.
func snapshotBlock(list []SnapInfo) Block {
	b := Block{Title: "Snapshot của host", Columns: []string{"Mã", "Thu thập lúc", "Đợt", "Trạng thái", "Chất lượng capture"}, Rows: [][]string{}}
	for _, s := range list {
		b.Rows = append(b.Rows, []string{s.ID, strings.TrimSpace(s.CollectedAt.In(saigonLoc()).Format("02/01/2006 15:04")), s.Batch, s.Status, s.Quality})
	}
	return b
}
