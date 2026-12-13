package policy

import (
	"net/netip"

	"itablev2/engine/internal/model"
)

// BadRange là policy BAD-RANGE: dải `-m iprange` khai sai (đảo ngược hoặc lệch octet không phải octet cuối) (D-041, D-048).
type BadRange struct{}

// Code trả mã policy.
func (*BadRange) Code() string { return "BAD-RANGE" }

// Required trả section bắt buộc.
func (*BadRange) Required() []string { return []string{SecRulesetIP} }

// OriginScope: chỉ rule do người dùng đặt (D-005).
func (*BadRange) OriginScope() []string { return []string{"user"} }

// DependsOnReach: BAD-RANGE là lỗi cú pháp dải, không phụ thuộc tập tới được (chốt lại điểm "tạm true" của D-154 theo D-161).
func (*BadRange) DependsOnReach(string) bool { return false }

// Evaluate duyệt mọi rule user (kể cả rule bị che) và báo dải sai.
func (p *BadRange) Evaluate(ctx *Context) []model.Finding {
	out := []model.Finding{}
	for i := range ctx.In.Rulesets {
		for j := range ctx.In.Rulesets[i].Chains {
			ch := &ctx.In.Rulesets[i].Chains[j]
			for k := range ch.Rules {
				out = append(out, p.ruleFindings(ctx, ch, &ch.Rules[k])...)
			}
		}
	}
	return out
}

// ruleFindings kiểm cả dải src và dst của một rule user occurrence 1.
func (p *BadRange) ruleFindings(ctx *Context, ch *model.Chain, r *model.Rule) []model.Finding {
	if r.OriginTag != "user" || r.Occurrence != 1 {
		return nil
	}
	var ev []model.Evidence
	for _, raw := range []struct {
		which string
		v     *string
	}{{"src", r.Match.SrcRangeRaw}, {"dst", r.Match.DstRangeRaw}} {
		if raw.v == nil {
			continue
		}
		if reason := badRangeReason(*raw.v); reason != "" {
			ev = append(ev, model.Evidence{Kind: "address", Detail: raw.which + "-range " + *raw.v + ": " + reason,
				Data: map[string]any{"range": *raw.v, "reason": reason, "side": raw.which}})
		}
	}
	if len(ev) == 0 {
		return nil
	}
	conf := "full"
	if r.MatchPrecision != "exact" {
		conf = "partial"
	}
	return []model.Finding{ctx.RuleFinding(p.Code(), "high", conf, ch, r, "Dải iprange khai sai", ev)}
}

// badRangeReason trả "reversed", "octet_skew" hoặc rỗng nếu dải hợp lý.
func badRangeReason(raw string) string {
	lo, hi, ok := splitRange(raw)
	if !ok {
		return ""
	}
	if lo.Compare(hi) > 0 {
		return "reversed"
	}
	if lo.Is4() && skewedOctet(lo, hi) && rangeSize(lo, hi) > 256 {
		return "octet_skew"
	}
	return ""
}

// skewedOctet cho biết hai đầu chỉ khác đúng một octet và octet đó không phải octet cuối.
func skewedOctet(lo, hi netip.Addr) bool {
	a, b := lo.As4(), hi.As4()
	diff, idx := 0, -1
	for i := range a {
		if a[i] != b[i] {
			diff, idx = diff+1, i
		}
	}
	return diff == 1 && idx < 3
}

// rangeSize trả số địa chỉ IPv4 của dải [lo, hi].
func rangeSize(lo, hi netip.Addr) uint64 {
	a, b := lo.As4(), hi.As4()
	toN := func(x [4]byte) uint64 { return uint64(x[0])<<24 | uint64(x[1])<<16 | uint64(x[2])<<8 | uint64(x[3]) }
	return toN(b) - toN(a) + 1
}
