package policy

import (
	"testing"

	"itablev2/engine/internal/model"
)

func TestDuplicate_PointsToOriginal(t *testing.T) {
	ctx := newCtx(t, model.Context{}, baseChain("ip", "filter", "INPUT", "input", "drop",
		rule(1, "accept", fp("aaaaaaaaaaaaaaaa")), rule(2, "accept", fp("aaaaaaaaaaaaaaaa"), occ(2))))
	fs := (&Duplicate{}).Evaluate(ctx)
	if len(fs) != 1 {
		t.Fatalf("want 1 finding, got %d", len(fs))
	}
	f := fs[0]
	if f.Severity != "low" || f.Subject.Rule.Occurrence != 2 || len(f.Evidence) != 1 {
		t.Fatalf("finding sai: %+v", f)
	}
	ev := f.Evidence[0]
	if ev.Kind != "related_rule" || *ev.Role != "duplicate_of" || ev.Rule.Occurrence != 1 || ev.Rule.Position != 1 {
		t.Fatalf("evidence sai: %+v", ev)
	}
}

func TestDuplicate_SkipsNonUser(t *testing.T) {
	ctx := newCtx(t, model.Context{}, baseChain("ip", "filter", "INPUT", "input", "drop",
		rule(1, "accept", fp("aaaaaaaaaaaaaaaa"), tag("docker")), rule(2, "accept", fp("aaaaaaaaaaaaaaaa"), tag("docker"), occ(2))))
	if fs := (&Duplicate{}).Evaluate(ctx); len(fs) != 0 {
		t.Fatalf("rule không phải user phải bỏ qua: %+v", fs)
	}
}
