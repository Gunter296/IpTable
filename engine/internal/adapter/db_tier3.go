package adapter

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"itablev2/engine/internal/model"
)

// validAt là điều kiện hiệu lực của dòng tầng 3 tại collected_at (tham số $2).
const validAt = "valid_from <= $2 AND (valid_to IS NULL OR $2 < valid_to)"

// sysctlKeys ánh xạ khoá sysctl sang trường của model.Sysctl.
var sysctlKeys = map[string]func(*model.Sysctl, *int){
	"net.ipv4.ip_forward":                 func(s *model.Sysctl, v *int) { s.IPForward = v },
	"net.ipv6.conf.all.forwarding":        func(s *model.Sysctl, v *int) { s.IPv6Forward = v },
	"net.ipv6.conf.all.disable_ipv6":      func(s *model.Sysctl, v *int) { s.DisableIPv6 = v },
	"net.bridge.bridge-nf-call-iptables":  func(s *model.Sysctl, v *int) { s.BridgeNfCallIptables = v },
	"net.bridge.bridge-nf-call-ip6tables": func(s *model.Sysctl, v *int) { s.BridgeNfCallIp6tables = v },
}

// readListens đọc listen_seen (chỉ tcp/udp) hiệu lực tại collected_at.
func (l *dbLoad) readListens() ([]model.Listen, error) {
	out := []model.Listen{}
	if !l.usable("LISTENING_SOCKETS") {
		return out, nil
	}
	rows, err := l.pool.Query(l.ctx, `SELECT proto, family, host(bind_addr), port, v6only, exe, "user" FROM listen_seen
		WHERE server_id = $1 AND section_code = 'LISTENING_SOCKETS' AND `+validAt+` ORDER BY row_id`, l.snap.serverID, l.snap.collectedAt)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var s model.Listen
		var fam string
		if err := rows.Scan(&s.Proto, &fam, &s.BindAddr, &s.Port, &s.V6only, &s.Exe, &s.User); err != nil {
			return nil, err
		}
		s.Proto = strings.TrimRight(s.Proto, "6")
		s.Family = &fam
		if s.Proto == "tcp" || s.Proto == "udp" {
			out = append(out, s)
		}
	}
	return out, rows.Err()
}

// readSysctl gom khoá sysctl từ host_kv của SYSCTL rồi FORWARDING (FORWARDING ghi đè); khoá thiếu = nil.
func (l *dbLoad) readSysctl() (model.Sysctl, error) {
	var s model.Sysctl
	for _, code := range []string{"SYSCTL", "FORWARDING"} {
		if !l.usable(code) {
			continue
		}
		rows, err := l.pool.Query(l.ctx, `SELECT key, value FROM host_kv WHERE server_id = $1 AND section_code = $3 AND `+validAt,
			l.snap.serverID, l.snap.collectedAt, code)
		if err != nil {
			return s, err
		}
		err = applySysctl(&s, rows)
		rows.Close()
		if err != nil {
			return s, err
		}
	}
	return s, nil
}

// rowScanner là phần của pgx.Rows mà applySysctl dùng.
type rowScanner interface {
	Next() bool
	Scan(dest ...any) error
	Err() error
}

// applySysctl đọc các dòng (key, value) và gán vào s theo sysctlKeys.
func applySysctl(s *model.Sysctl, rows rowScanner) error {
	for rows.Next() {
		var key string
		var val *string
		if err := rows.Scan(&key, &val); err != nil {
			return err
		}
		if set, ok := sysctlKeys[strings.TrimSpace(key)]; ok {
			set(s, atoiPtr(val))
		}
	}
	return rows.Err()
}

// atoiPtr đổi chuỗi sang *int; không phải số nguyên -> nil.
func atoiPtr(v *string) *int {
	if v == nil {
		return nil
	}
	n, err := strconv.Atoi(strings.TrimSpace(*v))
	if err != nil {
		return nil
	}
	return &n
}

// readProcesses đọc process_seen của section PROCESSES (chỉ exe và user).
func (l *dbLoad) readProcesses() ([]model.Process, error) {
	out := []model.Process{}
	if !l.usable("PROCESSES") {
		return out, nil
	}
	rows, err := l.pool.Query(l.ctx, `SELECT exe, "user" FROM process_seen WHERE server_id = $1 AND section_code = 'PROCESSES'
		AND exe <> '' AND `+validAt+` ORDER BY row_id`, l.snap.serverID, l.snap.collectedAt)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var p model.Process
		if err := rows.Scan(&p.Exe, &p.User); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// dockerRow là một container đọc từ docker_container.
type dockerRow struct {
	id, name   string
	ips, ports string
}

// readDockerPublish dựng danh sách cổng publish từ docker_container.port_bindings.
func (l *dbLoad) readDockerPublish() ([]model.DockerPublish, error) {
	out := []model.DockerPublish{}
	if !l.usable("DOCKER_INSPECT") {
		return out, nil
	}
	rows, err := l.pool.Query(l.ctx, `SELECT container_id, COALESCE(name,''), COALESCE(ips::text,'[]'), COALESCE(port_bindings::text,'{}')
		FROM docker_container WHERE server_id = $1 AND section_code = 'DOCKER_INSPECT' AND `+validAt+` ORDER BY row_id`,
		l.snap.serverID, l.snap.collectedAt)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var d dockerRow
		if err := rows.Scan(&d.id, &d.name, &d.ips, &d.ports); err != nil {
			return nil, err
		}
		pubs, err := publishOf(d)
		if err != nil {
			return nil, err
		}
		out = append(out, pubs...)
	}
	return out, rows.Err()
}

// publishOf chuyển một container thành các DockerPublish (quy ước của tools/build_engine_input.py).
func publishOf(d dockerRow) ([]model.DockerPublish, error) {
	var ips []struct {
		Cidr string `json:"cidr"`
	}
	if err := json.Unmarshal([]byte(d.ips), &ips); err != nil {
		return nil, fmt.Errorf("docker ips: %w", err)
	}
	var binds map[string][]map[string]any
	if err := json.Unmarshal([]byte(d.ports), &binds); err != nil {
		return nil, fmt.Errorf("docker port_bindings: %w", err)
	}
	var cip *string
	for _, x := range ips {
		if x.Cidr != "" {
			ip := strings.SplitN(x.Cidr, "/", 2)[0]
			cip = &ip
			break
		}
	}
	id, name := d.id, strings.TrimLeft(d.name, "/")
	var out []model.DockerPublish
	for key, bs := range binds {
		cport, proto, _ := strings.Cut(key, "/")
		if proto == "" {
			proto = "tcp"
		}
		for _, b := range bs {
			p := proto
			hip, _ := b["HostIp"].(string)
			pub := model.DockerPublish{ContainerID: &id, ContainerName: &name, Proto: &p, ContainerIP: cip,
				HostPort: anyInt(b["HostPort"]), ContainerPort: anyInt(cport)}
			if hip != "" {
				pub.HostIP = &hip
			}
			out = append(out, pub)
		}
	}
	return out, nil
}

// anyInt đổi chuỗi/số JSON sang *int; không đổi được -> nil.
func anyInt(v any) *int {
	switch x := v.(type) {
	case string:
		return atoiPtr(&x)
	case float64:
		n := int(x)
		return &n
	}
	return nil
}
