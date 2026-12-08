package adapter

import (
	"encoding/json"
	"strings"

	"itablev2/engine/internal/model"
)

// fillRulesets dựng rulesets/persistent_rulesets và đặt Snapshot.RulesetVersionID (ruleset runtime đầu tiên).
func (l *dbLoad) fillRulesets(in *model.EngineInput, metas []rulesetMeta) error {
	in.Rulesets, in.PersistentRulesets = []model.Ruleset{}, []model.Ruleset{}
	for _, m := range metas {
		ref := l.sections[m.section]
		if ref.versionID == nil {
			continue
		}
		rs, err := l.readRuleset(m, *ref.versionID)
		if err != nil {
			return err
		}
		if m.origin == "persistent" {
			in.PersistentRulesets = append(in.PersistentRulesets, rs)
			continue
		}
		if in.Snapshot.RulesetVersionID == nil {
			v := int(*ref.versionID)
			in.Snapshot.RulesetVersionID = &v
		}
		in.Rulesets = append(in.Rulesets, rs)
	}
	return nil
}

// readRuleset dựng một ruleset canonical từ version tầng 2 và siêu dữ liệu snapshot_ruleset.
func (l *dbLoad) readRuleset(m rulesetMeta, versionID int64) (model.Ruleset, error) {
	rs := model.Ruleset{SchemaVersion: "canonical-ruleset/1.0", ServerIP: l.snap.server.IP,
		CollectedAt: l.snap.collectedAt.UTC().Format("2006-01-02T15:04:05Z"), Source: m.source,
		CaptureQuality: m.capture, Sets: []model.Set{}}
	chains, err := l.readChains(versionID, m.origin)
	if err != nil {
		return rs, err
	}
	rs.Chains = chains
	if m.setsSection != nil {
		if ref := l.sections[*m.setsSection]; ref.versionID != nil {
			rs.Sets, err = l.readSets(*ref.versionID)
		}
	}
	return rs, err
}

// chainRow là một chain kèm id để gắn rule.
type chainRow struct {
	id int64
	c  model.Chain
}

// readChains đọc chain của version (lọc theo origin) rồi gắn rule theo position.
func (l *dbLoad) readChains(versionID int64, origin string) ([]model.Chain, error) {
	rows, err := l.pool.Query(l.ctx, `SELECT chain_id, family, table_name, chain_name, COALESCE(builtin,false), hook, priority,
		policy, COALESCE(origin_tag,'') FROM fw_chain WHERE version_id = $1 AND source_origin = $2 ORDER BY chain_id`, versionID, origin)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var cs []chainRow
	for rows.Next() {
		var r chainRow
		c := &r.c
		if err := rows.Scan(&r.id, &c.Family, &c.Table, &c.Name, &c.Builtin, &c.Hook, &c.Priority, &c.Policy, &c.OriginTag); err != nil {
			return nil, err
		}
		c.Rules = []model.Rule{}
		cs = append(cs, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return l.attachRules(cs, versionID)
}

// attachRules đọc mọi rule của version một lần và chia về chain.
func (l *dbLoad) attachRules(cs []chainRow, versionID int64) ([]model.Chain, error) {
	byChain, err := l.readRules(versionID)
	if err != nil {
		return nil, err
	}
	out := make([]model.Chain, 0, len(cs))
	for _, r := range cs {
		if rules, ok := byChain[r.id]; ok {
			r.c.Rules = rules
		}
		out = append(out, r.c)
	}
	return out, nil
}

// readRules đọc fw_rule của version, nhóm theo chain_id, giữ thứ tự position.
func (l *dbLoad) readRules(versionID int64) (map[int64][]model.Rule, error) {
	rows, err := l.pool.Query(l.ctx, `SELECT chain_id, position, file_line, COALESCE(raw,''), COALESCE(origin_tag,''),
		COALESCE(match::text,'{}'), COALESCE(verdict_kind,''), verdict_target, COALESCE(verdict_options::text,'{}'),
		COALESCE(match_precision,''), COALESCE(effective_match,''), COALESCE(trim(fingerprint),''), COALESCE(occurrence,1),
		COALESCE(warnings::text,'[]'), comment FROM fw_rule WHERE version_id = $1 ORDER BY chain_id, position, rule_id`, versionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64][]model.Rule{}
	for rows.Next() {
		var cid int64
		var r model.Rule
		var match, opts, warns string
		if err := rows.Scan(&cid, &r.Position, &r.FileLine, &r.Raw, &r.OriginTag, &match, &r.Verdict.Kind, &r.Verdict.Target,
			&opts, &r.MatchPrecision, &r.EffectiveMatch, &r.Fingerprint, &r.Occurrence, &warns, &r.Comment); err != nil {
			return nil, err
		}
		if err := decodeRuleJSON(&r, match, opts, warns); err != nil {
			return nil, err
		}
		out[cid] = append(out[cid], r)
	}
	return out, rows.Err()
}

// decodeRuleJSON giải mã các cột jsonb (match, verdict options, warnings) vào rule.
func decodeRuleJSON(r *model.Rule, match, opts, warns string) error {
	if err := json.Unmarshal([]byte(match), &r.Match); err != nil {
		return err
	}
	if err := json.Unmarshal([]byte(opts), &r.Verdict.Options); err != nil {
		return err
	}
	return json.Unmarshal([]byte(warns), &r.Warnings)
}

// readSets đọc fw_set và thành viên của version (thứ tự thành viên = thứ tự ghi).
func (l *dbLoad) readSets(versionID int64) ([]model.Set, error) {
	rows, err := l.pool.Query(l.ctx, `SELECT s.name, s.type, s.family,
		COALESCE((SELECT array_agg(m.member ORDER BY m.ctid) FROM fw_set_member m WHERE m.set_id = s.set_id), '{}')
		FROM fw_set s WHERE s.version_id = $1 ORDER BY s.set_id`, versionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.Set{}
	for rows.Next() {
		var s model.Set
		var typ *string
		if err := rows.Scan(&s.Name, &typ, &s.Family, &s.Members); err != nil {
			return nil, err
		}
		s.Type = strings.TrimSpace(deref(typ))
		out = append(out, s)
	}
	return out, rows.Err()
}

// deref trả giá trị của con trỏ chuỗi, rỗng nếu nil.
func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
