package evaluator

import (
	"strings"
	"testing"

	"itablev2/engine/internal/model"
	"itablev2/engine/internal/policy"
)

// panicPolicy là policy giả panic khi đánh giá (mô phỏng bug trong một policy).
type panicPolicy struct{ fakePolicy }

// Evaluate panic giống lỗi chỉ số ngoài mảng.
func (p *panicPolicy) Evaluate(*policy.Context) []model.Finding {
	var xs []int
	_ = xs[3]
	return nil
}

// TestPanicInPolicyCarriesStageAndStack: panic trong một policy được bọc thành *StagePanic có tên policy và stack (D-281).
func TestPanicInPolicyCarriesStageAndStack(t *testing.T) {
	defer func() {
		r := recover()
		sp, ok := r.(*StagePanic)
		if !ok {
			t.Fatalf("muốn *StagePanic, có %T %v", r, r)
		}
		if sp.Stage != "policy:FAKE-PANIC" || !strings.Contains(string(sp.Stack), "panicPolicy") ||
			!strings.Contains(sp.Error(), "index out of range") {
			t.Fatalf("stage=%s err=%s stack=%s", sp.Stage, sp.Error(), sp.Stack)
		}
	}()
	pol := &panicPolicy{fakePolicy{code: "FAKE-PANIC", severity: "high"}}
	_, _ = EvaluateWith(mkInput(mkRule(1, "aaaaaaaaaaaaaaaa", 1)), testCfg(t, `{"version":"1.0"}`), "0.1.0", []policy.Policy{pol})
	t.Fatal("phải panic")
}

// TestGuardKeepsInnerStage: panic đã gắn bước ở trong không bị bước ngoài ghi đè.
func TestGuardKeepsInnerStage(t *testing.T) {
	defer func() {
		if sp := recover().(*StagePanic); sp.Stage != "inner" {
			t.Fatalf("stage=%s", sp.Stage)
		}
	}()
	guard("outer", func() { guard("inner", func() { panic("x") }) })
}
