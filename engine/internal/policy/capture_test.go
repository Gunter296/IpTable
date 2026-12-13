package policy

import (
	"testing"

	"itablev2/engine/internal/model"
)

// capCtx dựng ctx có completeness check (expected, captured) cho các cặp family/table.
func capCtx(t *testing.T, caps ...model.Capture) *Context {
	t.Helper()
	ctx := newCtx(t, model.Context{Capture: caps}, baseChain("ip", "filter", "INPUT", "input", "drop"))
	ctx.In.SectionStatus[SecCompleteness] = "ok"
	return ctx
}

// cap dựng một dòng completeness check.
func capRow(fam, table string, expected, captured *int) model.Capture {
	return model.Capture{Family: fam, Table: table, ExpectedRules: expected, CapturedRules: captured}
}

func TestCapture_OneFindingPerTable(t *testing.T) {
	ctx := capCtx(t, capRow("ip", "raw", intp(10), intp(9)), capRow("ip", "filter", intp(5), intp(5)), capRow("ip6", "filter", intp(8), intp(2)))
	fs := (&CaptureIncomplete{}).Evaluate(ctx)
	if len(fs) != 2 {
		t.Fatalf("%+v", fs)
	}
	f := fs[0]
	if f.PolicyCode != "CAPTURE-INCOMPLETE" || f.Severity != "info" || f.Subject.Scope != "host" || f.SubjectKey != "ip|raw" || *f.Subject.Table != "raw" {
		t.Fatalf("%+v", f)
	}
	if f.Evidence[0].Kind != "count" || f.Evidence[0].Data["expected"] != 10 || f.Evidence[0].Data["captured"] != 9 {
		t.Fatalf("evidence sai: %+v", f.Evidence)
	}
}

func TestCapture_NotIncompleteWhenEqual(t *testing.T) {
	ctx := capCtx(t, capRow("ip", "filter", intp(5), intp(5)), capRow("ip", "nat", intp(3), intp(4)))
	if fs := (&CaptureIncomplete{}).Evaluate(ctx); len(fs) != 0 {
		t.Fatalf("%+v", fs)
	}
}

func TestCapture_NilCountsIgnored(t *testing.T) {
	ctx := capCtx(t, capRow("ip", "filter", nil, intp(1)), capRow("ip", "nat", intp(3), nil))
	if fs := (&CaptureIncomplete{}).Evaluate(ctx); len(fs) != 0 {
		t.Fatalf("%+v", fs)
	}
}

func TestCapture_SectionMissingRequired(t *testing.T) {
	p := &CaptureIncomplete{}
	if r := p.Required(); len(r) != 1 || r[0] != SecCompleteness || p.OriginScope() != nil || p.DependsOnReach("host") {
		t.Fatal("meta sai")
	}
}

func TestIncompleteTables(t *testing.T) {
	ctx := capCtx(t, capRow("ip", "raw", intp(10), intp(9)), capRow("ip", "filter", intp(5), intp(5)))
	got := ctx.IncompleteTables()
	if len(got) != 1 || got[0].Table != "raw" || !ctx.TableIncomplete("ip", "raw") || ctx.TableIncomplete("ip", "filter") {
		t.Fatalf("%+v", got)
	}
}
