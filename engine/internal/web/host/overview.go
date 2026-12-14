package host

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"itablev2/engine/internal/web/webcore"
)

// overviewBlocks dựng tab Tổng quan giống prototype: Findings đang mở của host và Thông tin hệ thống & Kernel.
func overviewBlocks(ctx context.Context, c *webcore.Store, b webcore.Batch, ho webcore.HostObj, si SnapInfo) ([]Block, error) {
	fs, _, err := c.ListFindings(ctx, b, webcore.FindingFilter{ServerID: ho.ServerID})
	if err != nil {
		return nil, err
	}
	find := Block{Title: "Findings đang mở trên host", Columns: []string{"Mã Finding", "Severity", "Mã Policy", "Nhóm", "Đối tượng"}, Rows: [][]string{}}
	for _, f := range fs {
		find.Rows = append(find.Rows, []string{f.Key, f.Severity, f.Policy, f.Group, f.Subject})
	}
	kv, err := kvMap(ctx, c, ho.ServerID, si)
	if err != nil {
		return nil, err
	}
	sys := Block{Title: "Thông tin hệ thống & Kernel", Columns: []string{"Thuộc tính", "Giá trị"}, Rows: [][]string{
		{"Hostname / IP", fmt.Sprintf("%s (%s)", ho.Host, ho.IP)},
		{"OS / Kernel", joinNonEmpty(" · ", strings.TrimSpace(kv["os.name"]+" "+kv["os.version"]), kv["kernel.release"], kv["kernel.arch"])},
		{"Firewall Backend", firewallBackend(kv)},
		{"Trạng thái dữ liệu", dataLabel(ho.Data)},
	}}
	return []Block{find, sys}, nil
}

// kvMap đọc các khoá host_kv liên quan Tổng quan của snapshot; khoá có tiền tố section khi trùng tên.
func kvMap(ctx context.Context, c *webcore.Store, serverID int64, si SnapInfo) (map[string]string, error) {
	rows, err := c.Pool.Query(ctx, `SELECT section_code, key, coalesce(value,'') FROM host_kv WHERE `+
		kvScope("'OS_RELEASE','KERNEL','IPTABLES_BACKEND','BACKENDS_DETECTED'"), serverID, si.CollectedAt, si.ManifestID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var sec, k, v string
		if err := rows.Scan(&sec, &k, &v); err != nil {
			return nil, err
		}
		switch sec {
		case "OS_RELEASE", "KERNEL":
			out[k] = v
		default:
			out[sec+"/"+k] = v
		}
	}
	return out, rows.Err()
}

// firewallBackend ưu tiên IPTABLES_BACKEND, sau đó liệt kê backend phát hiện được (present).
func firewallBackend(kv map[string]string) string {
	var parts []string
	for k, v := range kv {
		if strings.HasPrefix(k, "IPTABLES_BACKEND/") {
			parts = append(parts, strings.TrimSpace(strings.TrimPrefix(k, "IPTABLES_BACKEND/")+" "+v))
		}
	}
	if len(parts) == 0 {
		for k, v := range kv {
			if strings.HasPrefix(k, "BACKENDS_DETECTED/") && v == "present" {
				parts = append(parts, strings.TrimPrefix(k, "BACKENDS_DETECTED/"))
			}
		}
	}
	sort.Strings(parts)
	return joinNonEmpty(", ", parts...)
}

// dataLabel đổi trạng thái dữ liệu sang nhãn hiển thị.
func dataLabel(d string) string {
	if d == "full" {
		return "Đủ (Full inventory)"
	}
	return "Thiếu một phần (Partial)"
}

// joinNonEmpty nối các phần không rỗng; rỗng hết thì trả "—".
func joinNonEmpty(sep string, parts ...string) string {
	var out []string
	for _, p := range parts {
		if strings.TrimSpace(p) != "" {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return "—"
	}
	return strings.Join(out, sep)
}
