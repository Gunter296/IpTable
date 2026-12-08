package trace

import (
	"context"
	"sort"

	"itablev2/engine/internal/model"
	"itablev2/engine/internal/walk"
)

// Trace mô phỏng đường đi của pkt qua ruleset của in (prerouting -> input/forward -> postrouting). Hàm thuần.
func Trace(ctx context.Context, in model.EngineInput, pkt Packet) (Result, error) {
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	fam, err := pickFamily(pkt)
	if err != nil {
		return Result{}, err
	}
	if !sectionUsable(in.SectionStatus["RULESET_RUNTIME_"+fam]) {
		return Result{Verdict: "unknown", Confidence: "partial", Steps: []Step{}, Reasons: []string{"ruleset_unavailable"}}, nil
	}
	r := newRunner(ctx, walk.NewWalker(in.Rulesets, fam))
	r.local = localAddrs(in)
	verdict, err := r.route(in, fam, pkt)
	if err != nil {
		return Result{}, err
	}
	return r.finalize(in, fam, verdict), nil
}

// pickFamily trả family của gói; src và dst phải cùng family.
func pickFamily(p Packet) (string, error) {
	if !p.Src.IsValid() || !p.Dst.IsValid() || p.Src.Is4() != p.Dst.Is4() {
		return "", ErrFamilyMismatch
	}
	if p.Dst.Is4() {
		return "ip", nil
	}
	return "ip6", nil
}

// sectionUsable cho biết section ruleset dùng được (ok hoặc empty).
func sectionUsable(s string) bool { return s == "ok" || s == "empty" }

// route chạy prerouting, chọn hướng rồi chạy hook tương ứng; trả verdict cuối.
func (r *runner) route(in model.EngineInput, fam string, pkt Packet) (string, error) {
	np, err := r.applyPrerouting(pkt, &NATInfo{})
	if err != nil {
		return "", err
	}
	if r.verdict != "accept" {
		return r.verdict, nil
	}
	switch direction(np, r.local) {
	case "input":
		return r.runHook("input", np)
	case "output":
		return r.runHook("output", np)
	}
	return r.forward(in, fam, np)
}

// forward xử lý gói chuyển tiếp: kiểm ip_forward, hook forward rồi ghi nhận postrouting.
func (r *runner) forward(in model.EngineInput, fam string, p Packet) (string, error) {
	fw := in.Context.Sysctl.IPForward
	if fam == "ip6" {
		fw = in.Context.Sysctl.IPv6Forward
	}
	switch {
	case fw == nil:
		r.reasons["ip_forward_unknown"] = true
	case *fw == 0:
		r.reasons["ip_forward_disabled"] = true
		r.steps = append(r.steps, Step{Hook: "forward", Action: "policy", Certainty: "matched"})
		return "drop", nil
	}
	v, err := r.runHook("forward", p)
	if err != nil || v != "accept" {
		return v, err
	}
	if err := r.recordPostrouting(r.pkt, r.nat); err != nil {
		return "", err
	}
	return r.verdict, nil
}

// finalize dựng Result: sắp/loại trùng lý do, đặt Confidence, thêm lý do capture_incomplete.
func (r *runner) finalize(in model.EngineInput, fam, verdict string) Result {
	for _, c := range in.Context.Capture {
		if c.Family == fam && r.tables[c.Table] && c.ExpectedRules != nil && c.CapturedRules != nil && *c.CapturedRules < *c.ExpectedRules {
			r.reasons["capture_incomplete:"+fam+"/"+c.Table] = true
		}
	}
	reasons := make([]string, 0, len(r.reasons))
	for k := range r.reasons {
		reasons = append(reasons, k)
	}
	sort.Strings(reasons)
	res := Result{Verdict: verdict, Steps: r.steps, Confidence: "full", Reasons: reasons}
	if res.Steps == nil {
		res.Steps = []Step{}
	}
	if len(reasons) > 0 {
		res.Confidence = "partial"
	}
	if r.nat != nil && (r.nat.DnatTo != "" || r.nat.Snat != "") {
		res.NAT = r.nat
	}
	return res
}
