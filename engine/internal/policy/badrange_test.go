package policy

import (
	"testing"

	"itablev2/engine/internal/model"
)

// rangeRule dựng rule ACCEPT có dải src/dst thô.
func rangeRule(pos int, src, dst string, opts ...ropt) model.Rule {
	r := rule(pos, "accept", opts...)
	if src != "" {
		r.Match.SrcRangeRaw = &src
	}
	if dst != "" {
		r.Match.DstRangeRaw = &dst
	}
	return r
}

func TestBadRange_Reversed(t *testing.T) {
	ctx := inputCtx(t, model.Context{}, rangeRule(1, "10.255.62.162-10.155.62.163", ""))
	f := mustOne(t, (&BadRange{}).Evaluate(ctx))
	if f.Severity != "high" || f.PolicyCode != "BAD-RANGE" || f.Evidence[0].Kind != "address" {
		t.Fatalf("%+v", f)
	}
}

func TestBadRange_OctetSkew(t *testing.T) {
	ctx := inputCtx(t, model.Context{}, rangeRule(1, "10.1.62.1-10.9.62.1", ""))
	f := mustOne(t, (&BadRange{}).Evaluate(ctx))
	if f.Evidence[0].Data["reason"] != "octet_skew" {
		t.Fatalf("%+v", f.Evidence)
	}
}

func TestBadRange_LastOctetOnlyOK(t *testing.T) {
	ctx := inputCtx(t, model.Context{}, rangeRule(1, "10.0.0.1-10.0.0.200", ""))
	if len((&BadRange{}).Evaluate(ctx)) != 0 {
		t.Fatal("khác octet cuối là bình thường")
	}
}

func TestBadRange_SmallRangeOK(t *testing.T) {
	ctx := inputCtx(t, model.Context{}, rangeRule(1, "10.0.1.250-10.0.2.5", ""))
	if len((&BadRange{}).Evaluate(ctx)) != 0 {
		t.Fatal("dải nhỏ qua ranh giới /24 không đáng báo")
	}
}

func TestBadRange_ShadowedStillReported(t *testing.T) {
	ctx := inputCtx(t, model.Context{}, rule(1, "drop"), rangeRule(2, "10.255.62.162-10.155.62.163", ""))
	mustOne(t, (&BadRange{}).Evaluate(ctx))
}

func TestBadRange_DstRange(t *testing.T) {
	ctx := inputCtx(t, model.Context{}, rangeRule(1, "", "10.9.0.5-10.1.0.5"))
	mustOne(t, (&BadRange{}).Evaluate(ctx))
}

func TestBadRange_NonUserIgnored(t *testing.T) {
	ctx := inputCtx(t, model.Context{}, rangeRule(1, "10.255.62.162-10.155.62.163", "", tag("docker")))
	if len((&BadRange{}).Evaluate(ctx)) != 0 {
		t.Fatal("chỉ rule user")
	}
}

func TestBadRange_Meta(t *testing.T) {
	p := &BadRange{}
	if p.Code() != "BAD-RANGE" || len(p.OriginScope()) != 1 || p.DependsOnReach("rule") || len(p.Required()) != 1 {
		t.Fatal("meta sai")
	}
}
