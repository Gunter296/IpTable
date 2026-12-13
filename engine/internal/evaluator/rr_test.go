package evaluator

import (
	"fmt"
	"sort"
	"strings"
	"testing"

	"itablev2/engine/internal/model"
)

// rrSummary rút gọn finding quan hệ rule thành "CODE/scope/severity/confidence/chain#pos".
func rrSummary(res model.EngineResult) []string {
	var out []string
	for _, f := range res.Findings {
		switch f.PolicyCode {
		case "SHADOWED", "REDUNDANT", "DEAD-AFTER-DROP":
			where := ""
			if f.Subject.Scope == "rule" {
				where = fmt.Sprintf("%s#%d", f.Subject.Rule.Chain, f.Subject.Rule.Position)
			} else {
				where = *f.Subject.Chain
			}
			out = append(out, strings.Join([]string{f.PolicyCode, f.Subject.Scope, f.Severity, f.Confidence, where}, "/"))
		}
	}
	sort.Strings(out)
	return out
}

// rrCases là kết quả mong đợi theo spec mục 11 (đã xem tay từng ca).
var rrCases = map[string][]string{
	"rr-01-accept-shadowed-by-drop":     {"SHADOWED/rule/medium/full/INPUT#2"},
	"rr-02-drop-shadowed-by-accept":     {"SHADOWED/rule/high/full/INPUT#2"},
	"rr-03-accept-redundant-by-accept":  {"REDUNDANT/rule/low/full/INPUT#2"},
	"rr-04-dead-after-drop":             {"DEAD-AFTER-DROP/rule/medium/full/INPUT#2"},
	"rr-05-unreached-chains":            {"DEAD-AFTER-DROP/rule/medium/full/INPUT#3", "REDUNDANT/chain/low/full/ORPHAN", "REDUNDANT/chain/low/full/STEP1", "REDUNDANT/chain/low/full/STEP2", "REDUNDANT/chain/low/full/TAIL"},
	"rr-06-cumulative-via-jump":         {"SHADOWED/rule/medium/full/CHILD#1"},
	"rr-07-two-paths-one-covered":       {"REDUNDANT/rule/low/full/INPUT#2"}, // chỉ lệnh jump bị che; rule CHILD#1 không báo
	"rr-08-return-partial":              {"SHADOWED/rule/medium/partial/USR#3"},
	"rr-09-over-approx":                 {"REDUNDANT/rule/low/partial/INPUT#4"},
	"rr-10-side-condition-not-covering": nil,
	"rr-11-greedy-cover-set":            {"SHADOWED/rule/medium/full/INPUT#4"},
	"rr-12-unreachable-by-jump":         {"REDUNDANT/rule/low/full/USR#1"},
	"rr-13-key-stable-on-insert":        {"SHADOWED/rule/medium/full/INPUT#3"},
	"rr-14-truncated":                   nil,
}

func TestRR_Cases(t *testing.T) {
	for name, want := range rrCases {
		got := rrSummary(runFixture(t, inputDir+"/"+name+".json"))
		if strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Errorf("%s: có %v, cần %v", name, got, want)
		}
	}
}

func TestRR_Truncated_Skipped(t *testing.T) {
	res := runFixture(t, inputDir+"/rr-14-truncated.json")
	n := 0
	for _, s := range res.Skipped {
		if s.PolicyCode == "SHADOWED" || s.PolicyCode == "REDUNDANT" || s.PolicyCode == "DEAD-AFTER-DROP" {
			n++
		}
	}
	if n != 3 {
		t.Fatalf("skipped = %+v", res.Skipped)
	}
}

func TestRR_EvidenceRoles(t *testing.T) {
	res := runFixture(t, inputDir+"/rr-11-greedy-cover-set.json")
	var roles []string
	for _, f := range res.Findings {
		if f.PolicyCode != "SHADOWED" {
			continue
		}
		for _, e := range f.Evidence {
			roles = append(roles, fmt.Sprintf("%s:%d", *e.Role, e.Rule.Position))
		}
	}
	if strings.Join(roles, ",") != "primary_cover:1,covered_by:3" {
		t.Fatalf("%v", roles)
	}
	res = runFixture(t, inputDir+"/rr-12-unreachable-by-jump.json")
	found := false
	for _, f := range res.Findings {
		for _, e := range f.Evidence {
			found = found || (f.PolicyCode == "REDUNDANT" && e.Role != nil && *e.Role == "unreachable_by_jump")
		}
	}
	if !found {
		t.Fatal("thiếu evidence unreachable_by_jump")
	}
}

func TestRR_KeyStableOnInsert(t *testing.T) {
	key := func(name string) string {
		for _, f := range runFixture(t, inputDir+"/"+name+".json").Findings {
			if f.PolicyCode == "SHADOWED" {
				return f.FindingKey
			}
		}
		return ""
	}
	k1, k13 := key("rr-01-accept-shadowed-by-drop"), key("rr-13-key-stable-on-insert")
	if k1 == "" || k1 != k13 {
		t.Fatalf("finding_key đổi khi chèn rule đầu chain: %q vs %q", k1, k13)
	}
}
