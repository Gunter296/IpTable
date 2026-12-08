package trace

import (
	"context"

	"itablev2/engine/internal/model"
	engtrace "itablev2/engine/internal/trace"
)

// stepObj là một bước trong phản hồi single.
type stepObj struct {
	Fingerprint string `json:"fingerprint"`
	Chain       string `json:"chain"`
	Action      string `json:"action"`
	Raw         string `json:"raw"`
}

// verdictOf ánh xạ verdict của engine sang ALLOW/DROP/null.
func verdictOf(v string) *string {
	var s string
	switch v {
	case "accept":
		s = "ALLOW"
	case "drop", "reject":
		s = "DROP"
	default:
		return nil
	}
	return &s
}

// reasonsOf gom lý do; lỗi trace/thiếu dữ liệu thành lý do dạng chữ.
func reasonsOf(r run) []string {
	switch {
	case !r.Have:
		return []string{errNoData.Error()}
	case r.Err != nil:
		return []string{"không trace được: " + r.Err.Error()}
	}
	out := append([]string{}, r.Res.Reasons...)
	return out
}

// rawIndex tra raw của rule theo (fingerprint, occurrence).
func rawIndex(in model.EngineInput) map[[2]any]string {
	m := map[[2]any]string{}
	for _, rs := range in.Rulesets {
		for _, c := range rs.Chains {
			for _, ru := range c.Rules {
				m[[2]any{ru.Fingerprint, ru.Occurrence}] = ru.Raw
			}
		}
	}
	return m
}

// stepsOf đổi các bước của engine sang dạng phản hồi.
func stepsOf(r run) []stepObj {
	out := []stepObj{}
	if !r.Have || r.Err != nil {
		return out
	}
	idx := rawIndex(r.In)
	for _, s := range r.Res.Steps {
		out = append(out, stepObj{Fingerprint: s.RuleFP, Chain: s.Table + ":" + s.Chain, Action: s.Action,
			Raw: idx[[2]any{s.RuleFP, s.Occurrence}]})
	}
	return out
}

// natOf trả NAT hoặc nil.
func natOf(r run) *engtrace.NATInfo {
	if !r.Have || r.Err != nil {
		return nil
	}
	return r.Res.NAT
}

// confidenceOf trả mức tin cậy ("partial" khi thiếu dữ liệu).
func confidenceOf(r run) string {
	if !r.Have || r.Err != nil || r.Res.Confidence == "" {
		return "partial"
	}
	return r.Res.Confidence
}

// verdictRun trả verdict của lần chạy (nil nếu không có).
func verdictRun(r run) *string {
	if !r.Have || r.Err != nil {
		return nil
	}
	return verdictOf(r.Res.Verdict)
}

// single dựng phản hồi chế độ một host (kèm on_host).
func (h *Handler) single(ctx context.Context, r run, p *params) map[string]any {
	reasons := reasonsOf(r)
	var onHost any
	if r.Have && r.Err == nil {
		oh, extra := h.onHost(ctx, r, p)
		onHost = oh
		reasons = append(reasons, extra...)
	}
	return map[string]any{"mode": "single", "host": r.T.Name, "ip": r.T.IP, "verdict": verdictRun(r), "nat": natOf(r),
		"confidence": confidenceOf(r), "reasons": reasons, "steps": stepsOf(r), "on_host": onHost}
}

// multi dựng phản hồi nhiều host.
func (h *Handler) multi(runs []run, p *params) map[string]any {
	rows := make([]map[string]any, 0, len(runs))
	for _, r := range runs {
		fp, raw := "", ""
		if st := stepsOf(r); len(st) > 0 {
			fp, raw = st[len(st)-1].Fingerprint, st[len(st)-1].Raw
		}
		rows = append(rows, map[string]any{"host": r.T.Name, "ip": r.T.IP, "verdict": verdictRun(r), "nat": natOf(r),
			"confidence": confidenceOf(r), "deciding_rule": raw, "fp": fp})
	}
	return map[string]any{"mode": "multi", "query_params": p.Raw, "rows": rows}
}
