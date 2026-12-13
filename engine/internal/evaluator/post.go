package evaluator

import (
	"itablev2/engine/internal/model"
	"itablev2/engine/internal/policyconfig"
)

// severityRank xếp hạng severity (cao hơn = nghiêm trọng hơn).
func severityRank(s string) int {
	switch s {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	case "info":
		return 1
	}
	return 0
}

// dropDuplicatesOfOthers bỏ finding không phải DUPLICATE trên rule có occurrence > 1 (D-016).
func dropDuplicatesOfOthers(in []model.Finding) []model.Finding {
	out := make([]model.Finding, 0, len(in))
	for _, f := range in {
		if f.PolicyCode != "DUPLICATE" && f.Subject.Rule != nil && f.Subject.Rule.Occurrence > 1 {
			continue
		}
		out = append(out, f)
	}
	return out
}

// assignPrimary gắn primary/primary_key theo D-036: severity cao nhất, bằng nhau thì policy đứng trước.
func assignPrimary(fs []model.Finding, cfg *policyconfig.Config) {
	groups := map[string][]int{}
	for i := range fs {
		fs[i].Primary, fs[i].PrimaryKey = true, nil
		if fs[i].SubjectKey != "" {
			groups[fs[i].SubjectKey] = append(groups[fs[i].SubjectKey], i)
		}
	}
	for _, idx := range groups {
		if len(idx) < 2 {
			continue
		}
		best := idx[0]
		for _, i := range idx[1:] {
			if better(cfg, fs[i], fs[best]) {
				best = i
			}
		}
		key := fs[best].FindingKey
		for _, i := range idx {
			if i != best {
				k := key
				fs[i].Primary, fs[i].PrimaryKey = false, &k
			}
		}
	}
}

// better cho biết a đáng làm finding chính hơn b.
func better(cfg *policyconfig.Config, a, b model.Finding) bool {
	if ra, rb := severityRank(a.Severity), severityRank(b.Severity); ra != rb {
		return ra > rb
	}
	if oa, ob := cfg.Order(a.PolicyCode), cfg.Order(b.PolicyCode); oa != ob {
		return oa < ob
	}
	return a.PolicyCode < b.PolicyCode
}

// attachDuplicateEvidence thêm evidence `count` liệt kê vị trí các bản trùng vào finding của rule gốc (D-016).
func attachDuplicateEvidence(in model.EngineInput, fs []model.Finding) {
	dups := map[string][]int{}
	for i := range in.Rulesets {
		for j := range in.Rulesets[i].Chains {
			ch := &in.Rulesets[i].Chains[j]
			for k := range ch.Rules {
				if r := &ch.Rules[k]; r.Occurrence > 1 {
					key := ch.Family + "|" + ch.Table + "|" + ch.Name + "|" + r.Fingerprint
					dups[key] = append(dups[key], r.Position)
				}
			}
		}
	}
	for i := range fs {
		ref := fs[i].Subject.Rule
		if ref == nil || ref.Occurrence != 1 {
			continue
		}
		if pos := dups[ref.Family+"|"+ref.Table+"|"+ref.Chain+"|"+ref.Fingerprint]; len(pos) > 0 {
			fs[i].Evidence = append(fs[i].Evidence, model.Evidence{
				Kind: "count", Detail: "rule có bản trùng", Data: map[string]any{"positions": pos}})
		}
	}
}
