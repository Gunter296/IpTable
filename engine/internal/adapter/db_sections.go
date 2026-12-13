package adapter

import (
	"encoding/json"

	"itablev2/engine/internal/model"
)

// sectionRef là một dòng manifest_section: trạng thái và version tầng 2 (nil nếu không có).
type sectionRef struct {
	status    string
	versionID *int64
}

// rulesetMeta là một dòng snapshot_ruleset (D-231).
type rulesetMeta struct {
	section     string
	origin      string
	source      model.Source
	capture     model.CaptureQuality
	setsSection *string
}

// readManifest đọc manifest_section của snapshot thành map mã section -> sectionRef.
func (l *dbLoad) readManifest() (map[string]sectionRef, error) {
	rows, err := l.pool.Query(l.ctx, "SELECT section_code, status, version_id FROM manifest_section WHERE manifest_id = $1", *l.snap.manifestID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]sectionRef{}
	for rows.Next() {
		var code string
		var ref sectionRef
		if err := rows.Scan(&code, &ref.status, &ref.versionID); err != nil {
			return nil, err
		}
		out[code] = ref
	}
	return out, rows.Err()
}

// usable cho biết section có dữ liệu dùng được (ok/empty/truncated, như Loader ghi tầng 3).
func (l *dbLoad) usable(code string) bool {
	switch l.sections[code].status {
	case "ok", "empty", "truncated":
		return true
	}
	return false
}

// readRulesetMetas đọc snapshot_ruleset theo thứ tự ord.
func (l *dbLoad) readRulesetMetas() ([]rulesetMeta, error) {
	rows, err := l.pool.Query(l.ctx, `SELECT section_code, origin, source::text, capture_quality::text, sets_section
		FROM snapshot_ruleset WHERE snapshot_id = $1 ORDER BY ord`, l.snap.id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []rulesetMeta
	for rows.Next() {
		var m rulesetMeta
		var src, cq string
		if err := rows.Scan(&m.section, &m.origin, &src, &cq, &m.setsSection); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(src), &m.source); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(cq), &m.capture); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// sectionStatus dựng section_status: mọi section không absent, cộng khoá logic RULESET_RUNTIME_<family>.
func (l *dbLoad) sectionStatus(metas []rulesetMeta) map[string]string {
	out := map[string]string{}
	for code, ref := range l.sections {
		if ref.status != "absent" {
			out[code] = ref.status
		}
	}
	for _, k := range []struct {
		key    string
		scopes [2]string
	}{{"RULESET_RUNTIME_ip", [2]string{"ipv4", "both"}}, {"RULESET_RUNTIME_ip6", [2]string{"ipv6", "both"}}} {
		for _, m := range metas {
			scope := m.source.FamilyScope
			if scope == "" {
				scope = "ipv4"
			}
			if m.origin == "runtime" && (scope == k.scopes[0] || scope == k.scopes[1]) {
				st, ok := l.sections[m.section]
				if !ok || st.status == "absent" {
					out[k.key] = "ok"
				} else {
					out[k.key] = st.status
				}
				break
			}
		}
	}
	return out
}
