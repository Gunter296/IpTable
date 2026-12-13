package policy

import "itablev2/engine/internal/model"

// Duplicate là policy DUPLICATE: rule trùng y hệt trỏ về rule gốc (D-016).
type Duplicate struct{}

// Code trả mã policy.
func (*Duplicate) Code() string { return "DUPLICATE" }

// Required trả các section bắt buộc.
func (*Duplicate) Required() []string { return []string{SecRulesetIP} }

// OriginScope giới hạn DUPLICATE ở rule do người dùng viết (D-005).
func (*Duplicate) OriginScope() []string { return []string{"user"} }

// DependsOnReach: DUPLICATE so fingerprint trong chain, không dùng reach (D-152).
func (*Duplicate) DependsOnReach(string) bool { return false }

// Evaluate sinh finding cho mọi bản trùng (occurrence > 1) của rule user.
func (d *Duplicate) Evaluate(ctx *Context) []model.Finding {
	out := []model.Finding{}
	for i := range ctx.In.Rulesets {
		for j := range ctx.In.Rulesets[i].Chains {
			ch := &ctx.In.Rulesets[i].Chains[j]
			out = append(out, d.chainFindings(ctx, ch)...)
		}
	}
	return out
}

// chainFindings xét các bản trùng trong một chain.
func (d *Duplicate) chainFindings(ctx *Context, ch *model.Chain) []model.Finding {
	var out []model.Finding
	first := map[string]*model.Rule{}
	for k := range ch.Rules {
		if ch.Rules[k].Occurrence == 1 {
			first[ch.Rules[k].Fingerprint] = &ch.Rules[k]
		}
	}
	for k := range ch.Rules {
		r := &ch.Rules[k]
		orig := first[r.Fingerprint]
		if r.Occurrence <= 1 || orig == nil || !InScope(d, r.OriginTag) {
			continue
		}
		role := "duplicate_of"
		ref := model.RuleRefOf(ch, orig)
		ev := []model.Evidence{{Kind: "related_rule", Role: &role, Rule: &ref, Detail: "trùng với rule gốc ở vị trí " + itoa(orig.Position)}}
		conf := "full"
		if ctx.TableIncomplete(ch.Family, ch.Table) {
			conf = "partial"
		}
		out = append(out, ctx.RuleFinding(d.Code(), "low", conf, ch, r, "Rule trùng y hệt rule gốc", ev))
	}
	return out
}
