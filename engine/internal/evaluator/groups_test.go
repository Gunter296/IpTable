package evaluator

import (
	"path/filepath"
	"strings"
	"testing"
)

// TestEvaluate_AllGroupsGoldenStable kiểm mỗi nhóm fixture M8 có đủ ca và mọi ca chạy hai lần cho cùng kết quả (TestGolden_Deterministic)
// và khớp golden (TestGolden); test này chốt số ca tối thiểu để không ai lỡ xoá nhóm.
func TestEvaluate_AllGroupsGoldenStable(t *testing.T) {
	want := map[string]int{"rr-": 14, "ch-": 17, "ops-": 12, "ex-": 16, "ct-": 12, "ag-": 9}
	got := map[string]int{}
	for _, f := range fixtures(t) {
		base := filepath.Base(f)
		for p := range want {
			if strings.HasPrefix(base, p) {
				got[p]++
			}
		}
	}
	for p, n := range want {
		if got[p] < n {
			t.Errorf("nhóm %s* có %d ca, cần ≥ %d", p, got[p], n)
		}
	}
}
