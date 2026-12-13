package policy

import (
	"path"

	"itablev2/engine/internal/model"
)

// IncompleteTables trả các dòng completeness check thu thiếu rule (captured < expected, cả hai đều có số).
func (c *Context) IncompleteTables() []model.Capture {
	var out []model.Capture
	for _, cp := range c.In.Context.Capture {
		if cp.ExpectedRules != nil && cp.CapturedRules != nil && *cp.CapturedRules < *cp.ExpectedRules {
			out = append(out, cp)
		}
	}
	return out
}

// HostFinding dựng finding scope host cho một family/table; subject_key = family|table.
func (c *Context) HostFinding(code, severity, confidence, family, table, msg string, ev []model.Evidence) model.Finding {
	sk := family + "|" + table
	if ev == nil {
		ev = []model.Evidence{}
	}
	f, t := family, table
	return model.Finding{
		FindingKey: canonKey(c.In.Server.IP, code, sk), PolicyCode: code, Severity: severity, Confidence: confidence,
		Subject: model.Subject{Scope: "host", Family: &f, Table: &t}, Message: msg, Evidence: ev, Primary: true, SubjectKey: sk,
	}
}

// CaptureIncomplete là policy CAPTURE-INCOMPLETE: dữ liệu thu thập thiếu rule ở một family/table (D-006, D-047).
type CaptureIncomplete struct{}

// Code trả mã policy.
func (*CaptureIncomplete) Code() string { return "CAPTURE-INCOMPLETE" }

// Required trả section completeness check; thiếu thì skipped, không gắn partial.
func (*CaptureIncomplete) Required() []string { return []string{SecCompleteness} }

// OriginScope: finding cấp host, không theo rule.
func (*CaptureIncomplete) OriginScope() []string { return nil }

// DependsOnReach: CAPTURE-INCOMPLETE là finding cấu trúc, không dùng reach.
func (*CaptureIncomplete) DependsOnReach(string) bool { return false }

// Evaluate trả một finding Info cho mỗi family/table thu thiếu.
func (p *CaptureIncomplete) Evaluate(ctx *Context) []model.Finding {
	out := []model.Finding{}
	for _, cp := range ctx.IncompleteTables() {
		ev := []model.Evidence{
			{Kind: "count", Detail: "số rule kỳ vọng / thu được", Data: map[string]any{"expected": *cp.ExpectedRules, "captured": *cp.CapturedRules}},
			{Kind: "note", Detail: "nguồn đã dùng: " + captureSource(ctx, cp)},
		}
		out = append(out, ctx.HostFinding(p.Code(), "info", "full", cp.Family, cp.Table, "Dữ liệu thu thập thiếu rule ở "+cp.Family+"/"+cp.Table, ev))
	}
	return out
}

// captureSource trả mã section nguồn của ruleset có chain thuộc family/table; "không rõ" nếu không tìm thấy.
func captureSource(ctx *Context, cp model.Capture) string {
	for i := range ctx.In.Rulesets {
		for j := range ctx.In.Rulesets[i].Chains {
			c := &ctx.In.Rulesets[i].Chains[j]
			if c.Family == cp.Family && c.Table == cp.Table {
				return path.Base(ctx.In.Rulesets[i].Source.SectionCode)
			}
		}
	}
	return "không rõ"
}
