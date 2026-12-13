package policy_test

import (
	"testing"

	"itablev2/engine/internal/policy"
	"itablev2/engine/internal/policyconfig"
)

func TestRegistry_AllCodesInDefaultOrder(t *testing.T) {
	order := map[string]bool{}
	for _, c := range policyconfig.DefaultOrder {
		order[c] = true
	}
	for _, p := range policy.Registry() {
		if !order[p.Code()] {
			t.Errorf("mã %s không có trong DefaultOrder", p.Code())
		}
	}
	// Mọi mã trong DefaultOrder đều có policy trừ các mã sinh bởi bước hậu xử lý hoặc chưa cài.
	have := map[string]bool{}
	for _, p := range policy.Registry() {
		have[p.Code()] = true
	}
	for _, c := range policyconfig.DefaultOrder {
		if !have[c] && c != "STALE" && c != "COLLECTION-FAILED" && c != "K8S-CONTROL-PLANE" {
			t.Errorf("DefaultOrder có %s nhưng Registry chưa cài", c)
		}
	}
}

func TestRegistry_AllPoliciesDeclareReachClass(t *testing.T) {
	for _, p := range policy.Registry() {
		if _, ok := p.(policy.ReachAware); !ok {
			t.Errorf("%s chưa cài ReachAware (D-152)", p.Code())
		}
	}
	if _, ok := policy.Policy(&policy.AggregateExposure{}).(policy.ReachAware); !ok {
		t.Error("EXPOSURE-AGG phải ReachAware")
	}
}

func TestRegistry_NoDuplicateCodes(t *testing.T) {
	seen := map[string]bool{}
	for _, p := range policy.Registry() {
		if seen[p.Code()] {
			t.Errorf("mã %s đăng ký hai lần", p.Code())
		}
		seen[p.Code()] = true
	}
}

func TestRegistry_ExposureAggNotRegistered(t *testing.T) {
	for _, p := range policy.Registry() {
		if p.Code() == "EXPOSURE-AGG" {
			t.Fatal("EXPOSURE-AGG là bước hậu xử lý, không vào Registry/policy_def")
		}
	}
}
