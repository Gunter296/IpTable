package adapter

import (
	"encoding/json"
	"strings"

	"itablev2/engine/internal/model"
)

// readContext dựng khối context từ tầng 2 (interface, route, ip rule), capture_check và tầng 3.
func (l *dbLoad) readContext() (model.Context, error) {
	c := model.Context{}
	var err error
	steps := []func() error{
		func() (e error) { c.Interfaces, e = l.readInterfaces(); return },
		func() (e error) { c.Routes, e = l.readRoutes(); return },
		func() (e error) { c.IPRules, e = l.readIPRules(); return },
		func() (e error) { c.Capture, e = l.readCapture(); return },
		func() (e error) { c.Listens, e = l.readListens(); return },
		func() (e error) { c.Sysctl, e = l.readSysctl(); return },
		func() (e error) { c.DockerPublish, e = l.readDockerPublish(); return },
		func() (e error) { c.Processes, e = l.readProcesses(); return },
	}
	for _, s := range steps {
		if err = s(); err != nil {
			return c, err
		}
	}
	return c, nil
}

// tier2Version trả version_id của section tầng 2 nếu section dùng được.
func (l *dbLoad) tier2Version(code string) (int64, bool) {
	ref := l.sections[code]
	if ref.versionID == nil || !l.usable(code) {
		return 0, false
	}
	return *ref.versionID, true
}

// readInterfaces đọc net_interface của section NET_INTERFACES.
func (l *dbLoad) readInterfaces() ([]model.Interface, error) {
	out := []model.Interface{}
	v, ok := l.tier2Version("NET_INTERFACES")
	if !ok {
		return out, nil
	}
	rows, err := l.pool.Query(l.ctx, "SELECT name, state, kind, COALESCE(addrs::text,'[]') FROM net_interface WHERE version_id = $1 ORDER BY iface_id", v)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var i model.Interface
		var addrs string
		if err := rows.Scan(&i.Name, &i.State, &i.Kind, &addrs); err != nil {
			return nil, err
		}
		i.Addrs = []model.Addr{}
		if err := json.Unmarshal([]byte(addrs), &i.Addrs); err != nil {
			return nil, err
		}
		out = append(out, i)
	}
	return out, rows.Err()
}

// readRoutes đọc route unicast của section ROUTES; route mặc định có dst = nil.
func (l *dbLoad) readRoutes() ([]model.Route, error) {
	out := []model.Route{}
	v, ok := l.tier2Version("ROUTES")
	if !ok {
		return out, nil
	}
	rows, err := l.pool.Query(l.ctx, `SELECT family, COALESCE(table_name,'main'), dst, gateway, dev, proto, scope FROM route
		WHERE version_id = $1 AND (type IS NULL OR type = 'unicast') ORDER BY ctid`, v)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var r model.Route
		if err := rows.Scan(&r.Family, &r.Table, &r.Dst, &r.Gateway, &r.Dev, &r.Proto, &r.Scope); err != nil {
			return nil, err
		}
		if r.Dst != nil && (*r.Dst == "default" || *r.Dst == "0.0.0.0/0" || *r.Dst == "::/0") {
			r.Dst = nil
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// readIPRules đọc ip_rule của section POLICY_ROUTING; selector = các điều kiện nối bằng khoảng trắng.
func (l *dbLoad) readIPRules() ([]model.IPRule, error) {
	out := []model.IPRule{}
	v, ok := l.tier2Version("POLICY_ROUTING")
	if !ok {
		return out, nil
	}
	rows, err := l.pool.Query(l.ctx, `SELECT family, COALESCE(priority,0), from_cidr, to_cidr, fwmark, iif, table_name
		FROM ip_rule WHERE version_id = $1 ORDER BY ctid`, v)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var r model.IPRule
		var from, to, mark, iif *string
		if err := rows.Scan(&r.Family, &r.Priority, &from, &to, &mark, &iif, &r.Table); err != nil {
			return nil, err
		}
		sel := Selector(from, to, mark, iif)
		if sel != "" {
			r.Selector = &sel
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Selector ghép điều kiện `ip rule` thành chuỗi (dùng chung quy ước với tools/build_engine_input.py).
func Selector(from, to, fwmark, iif *string) string {
	var parts []string
	for _, p := range [][2]any{{"from", from}, {"to", to}, {"fwmark", fwmark}, {"iif", iif}} {
		if v := p[1].(*string); v != nil && *v != "" {
			parts = append(parts, p[0].(string)+" "+*v)
		}
	}
	return strings.Join(parts, " ")
}

// readCapture đọc capture_check của snapshot.
func (l *dbLoad) readCapture() ([]model.Capture, error) {
	rows, err := l.pool.Query(l.ctx, `SELECT family, table_name, expected_rules, captured_rules FROM capture_check
		WHERE snapshot_id = $1 ORDER BY family, table_name`, l.snap.id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.Capture{}
	for rows.Next() {
		var c model.Capture
		var captured int
		if err := rows.Scan(&c.Family, &c.Table, &c.ExpectedRules, &captured); err != nil {
			return nil, err
		}
		c.CapturedRules = &captured
		out = append(out, c)
	}
	return out, rows.Err()
}
