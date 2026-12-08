package trace

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"itablev2/engine/internal/web/server"
)

// valid là điều kiện bản ghi còn hiệu lực tại thời điểm snapshot (tham số $2).
const valid = `server_id=$1 AND valid_from <= $2 AND (valid_to IS NULL OR valid_to > $2)`

// onHost dựng khối on_host và các lý do bổ sung; lỗi truy vấn chỉ làm khối tương ứng rỗng.
func (h *Handler) onHost(ctx context.Context, r run, p *params) (map[string]any, []string) {
	oh := map[string]any{"iface_in": nilIfEmpty(r.IfaceIn), "iface_out": nilIfEmpty(r.IfaceOut),
		"container": h.container(ctx, r, p), "socket": nil, "process": nil, "file": nil,
		"recent_files": h.recentFiles(ctx, r), "flows": h.flows(ctx, r, p)}
	var reasons []string
	if r.Local {
		sock, proc, file := h.listener(ctx, r, p)
		oh["socket"], oh["process"], oh["file"] = sock, proc, file
		if sock == nil {
			reasons = append(reasons, fmt.Sprintf("socket nghe %s/%d không có trong snapshot", p.Proto, p.Dport))
		}
	}
	return oh, reasons
}

// nilIfEmpty trả nil cho chuỗi rỗng.
func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// listener tìm socket nghe khớp proto/port/địa chỉ đích.
func (h *Handler) listener(ctx context.Context, r run, p *params) (sock, proc, file map[string]any) {
	var bind, exe, user, name, unit, pkg, sha *string
	var port int
	err := h.Core.Pool.QueryRow(ctx, `SELECT host(bind_addr), port, exe, "user", process, unit, pkg, sha256 FROM listen_seen
		WHERE `+valid+` AND proto=$3 AND port=$4 AND (bind_addr IN ('0.0.0.0','::') OR bind_addr=$5::inet)
		ORDER BY (bind_addr IN ('0.0.0.0','::')) , row_id LIMIT 1`, r.T.ServerID, r.SnapAt, p.Proto, p.Dport, p.Dst.String()).
		Scan(&bind, &port, &exe, &user, &name, &unit, &pkg, &sha)
	if err != nil {
		return nil, nil, nil
	}
	sock = map[string]any{"proto": p.Proto, "bind_addr": deref(bind), "port": port, "user": user}
	proc = map[string]any{"name": name, "exe": exe, "user": user, "unit": unit}
	if exe != nil {
		file = map[string]any{"exe": *exe, "sha256": sha, "pkg": pkg}
	}
	return sock, proc, file
}

// deref trả giá trị chuỗi hoặc rỗng.
func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// container tìm container có IP trùng src hoặc dst.
func (h *Handler) container(ctx context.Context, r run, p *params) any {
	rows, err := h.Core.Pool.Query(ctx, `SELECT container_id, coalesce(name,''), coalesce(network_mode,''), coalesce(ips,'[]'::jsonb)
		FROM docker_container WHERE `+valid, r.T.ServerID, r.SnapAt)
	if err != nil {
		return nil
	}
	defer rows.Close()
	for rows.Next() {
		var id, name, mode string
		var raw []byte
		if rows.Scan(&id, &name, &mode, &raw) != nil {
			continue
		}
		if containsAddr(raw, p.Src, p.Dst) {
			return map[string]any{"id": id, "name": strings.TrimPrefix(name, "/"), "network_mode": mode}
		}
	}
	return nil
}

// containsAddr kiểm tra mảng ips JSON ([{cidr,network}]) có địa chỉ trong as.
func containsAddr(raw []byte, as ...netip.Addr) bool {
	var ips []struct{ Cidr string }
	if json.Unmarshal(raw, &ips) != nil {
		return false
	}
	for _, ip := range ips {
		pf, err := netip.ParsePrefix(ip.Cidr)
		for _, a := range as {
			if err == nil && pf.Addr().Unmap() == a {
				return true
			}
		}
	}
	return false
}

// recentFiles trả tối đa 5 file đổi gần nhất tại thời điểm snapshot.
func (h *Handler) recentFiles(ctx context.Context, r run) []map[string]any {
	out := []map[string]any{}
	rows, err := h.Core.Pool.Query(ctx, `SELECT path, mtime FROM recent_file WHERE `+valid+` ORDER BY mtime DESC NULLS LAST, row_id LIMIT 5`,
		r.T.ServerID, r.SnapAt)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var path string
		var mt *time.Time
		if rows.Scan(&path, &mt) == nil {
			out = append(out, map[string]any{"path": path, "mtime": fmtTime(mt)})
		}
	}
	return out
}

// flows trả tối đa 10 luồng đã thấy tới cổng đích.
func (h *Handler) flows(ctx context.Context, r run, p *params) []map[string]any {
	out := []map[string]any{}
	rows, err := h.Core.Pool.Query(ctx, `SELECT coalesce(proto,''), host(src), host(dst), dport, coalesce(state,''), coalesce(process,''),
		coalesce(direction,''), coalesce(times_seen,0) FROM flow_seen WHERE `+valid+` AND dport=$3
		ORDER BY times_seen DESC NULLS LAST, row_id LIMIT 10`, r.T.ServerID, r.SnapAt, p.Dport)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var pr, src, dst, st, pc, dir string
		var dp *int
		var n int
		if rows.Scan(&pr, &src, &dst, &dp, &st, &pc, &dir, &n) == nil {
			out = append(out, map[string]any{"proto": pr, "src": src, "dst": dst, "dport": dp, "state": st,
				"process": pc, "direction": dir, "times_seen": n})
		}
	}
	return out
}

// fmtTime định dạng thời điểm hiển thị.
func fmtTime(t *time.Time) any {
	if t == nil {
		return nil
	}
	return server.DisplayTime(*t)
}
