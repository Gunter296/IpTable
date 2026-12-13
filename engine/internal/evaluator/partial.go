package evaluator

import (
	"itablev2/engine/internal/model"
	"itablev2/engine/internal/policy"
)

// tableKey là một cặp family/table bị CAPTURE-INCOMPLETE.
type tableKey struct{ family, table string }

// markPartial gắn confidence = partial theo loại policy (D-152): policy cấu trúc chỉ khi đúng family/table của subject thiếu,
// policy "tới được" khi có bất kỳ table nào của family thiếu. Không đổi severity, không skipped.
func markPartial(ctx *policy.Context, pols map[string]policy.Policy, fs []model.Finding) {
	inc := map[tableKey]bool{}
	for _, c := range ctx.IncompleteTables() {
		inc[tableKey{c.Family, c.Table}] = true
	}
	if len(inc) == 0 {
		return
	}
	for i := range fs {
		f := &fs[i]
		if f.PolicyCode == "CAPTURE-INCOMPLETE" || f.Confidence == "partial" {
			continue
		}
		fam, table := subjectFamilyTable(f.Subject)
		if fam == "" {
			continue
		}
		if incompleteFor(inc, fam, table, dependsOnReach(pols[f.PolicyCode], f.Subject.Scope)) {
			f.Confidence = "partial"
		}
	}
}

// dependsOnReach hỏi policy có dùng reach ở scope không; policy không cài ReachAware coi là cấu trúc (false).
func dependsOnReach(p policy.Policy, scope string) bool {
	if ra, ok := p.(policy.ReachAware); ok {
		return ra.DependsOnReach(scope)
	}
	return false
}

// subjectFamilyTable trả family/table của subject (rule, chain hoặc host); rỗng nếu không xác định.
func subjectFamilyTable(s model.Subject) (family, table string) {
	if s.Rule != nil {
		return s.Rule.Family, s.Rule.Table
	}
	if s.Family != nil {
		family = *s.Family
	}
	if s.Table != nil {
		table = *s.Table
	}
	return family, table
}

// incompleteFor cho biết subject (family, table) bị ảnh hưởng: reachDep=true xét mọi table của family, false xét đúng table.
// Family `inet` ứng với cả ip và ip6.
func incompleteFor(inc map[tableKey]bool, family, table string, reachDep bool) bool {
	fams := []string{family}
	if family == "inet" {
		fams = []string{"ip", "ip6"}
	}
	for k := range inc {
		for _, f := range fams {
			if k.family == f && (reachDep || k.table == table) {
				return true
			}
		}
	}
	return false
}

// policyIndex dựng bảng mã → policy để markPartial tra loại policy.
func policyIndex(pols []policy.Policy) map[string]policy.Policy {
	out := make(map[string]policy.Policy, len(pols))
	for _, p := range pols {
		out[p.Code()] = p
	}
	return out
}

// markEdgesPartial gắn confidence = partial cho mọi cạnh của family có table thiếu (cạnh là loại "tới được", D-152).
func markEdgesPartial(ctx *policy.Context, es []model.Edge) {
	inc := map[tableKey]bool{}
	for _, c := range ctx.IncompleteTables() {
		inc[tableKey{c.Family, c.Table}] = true
	}
	for i := range es {
		if es[i].Confidence == "" {
			es[i].Confidence = "full"
		}
		if incompleteFor(inc, es[i].Family, "", true) {
			es[i].Confidence = "partial"
		}
	}
}
