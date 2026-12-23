// Package evaluator là lõi thuần: EngineInput + PolicyConfig -> EngineResult (không biết DB).
package evaluator

import (
	"fmt"
	"sort"

	"itablev2/engine/internal/canon"
	"itablev2/engine/internal/edges"
	"itablev2/engine/internal/model"
	"itablev2/engine/internal/policy"
	"itablev2/engine/internal/policyconfig"
	"itablev2/engine/internal/walk"
)

// EngineVersion là phiên bản binary Engine (vào input_hash).
const EngineVersion = "0.1.0"

// Evaluate chạy các policy đã đăng ký trên input.
func Evaluate(in model.EngineInput, cfg *policyconfig.Config, engineVersion string) (model.EngineResult, error) {
	return EvaluateWith(in, cfg, engineVersion, policy.Registry())
}

// EvaluateWith chạy một danh sách policy tuỳ chọn (dùng cho test với policy giả).
func EvaluateWith(in model.EngineInput, cfg *policyconfig.Config, engineVersion string, pols []policy.Policy) (model.EngineResult, error) {
	if cfg == nil {
		return model.EngineResult{}, fmt.Errorf("thiếu cấu hình policy")
	}
	in.PolicyConfig.SHA256 = cfg.SHA256
	walkers := map[string]*walk.Walker{
		"ip": walk.NewWalker(in.Rulesets, "ip"), "ip6": walk.NewWalker(in.Rulesets, "ip6")}
	ctx := &policy.Context{In: &in, Cfg: cfg, Walkers: walkers}
	guard("reach", func() { ctx.Reach = policy.BuildReach(ctx) })
	findings, skipped := runPolicies(ctx, cfg, pols)
	guard("policy:AGGREGATE", func() { findings = append(findings, aggregateFindings(ctx, cfg, findings)...) })
	guard("postprocess", func() {
		markPartial(ctx, policyIndex(pols), findings)
		findings = dropDuplicatesOfOthers(findings)
		assignPrimary(findings, cfg)
		attachDuplicateEvidence(in, findings)
	})
	var es []model.Edge
	var err error
	guard("edges", func() { es, err = edges.Compute(in, edgeWalkers(in, walkers)) })
	if err != nil {
		return model.EngineResult{}, &StageError{Stage: "edges", Err: err}
	}
	guard("edges", func() { markEdgesPartial(ctx, es) })
	sort.Slice(findings, func(i, j int) bool { return findings[i].FindingKey < findings[j].FindingKey })
	sort.Slice(skipped, func(i, j int) bool { return skipped[i].PolicyCode < skipped[j].PolicyCode })
	return model.EngineResult{
		SchemaVersion: "engine-result/1.0", EngineVersion: engineVersion, PolicySetVersion: cfg.SHA256,
		InputHash: canon.InputHash(in, engineVersion), ServerIP: in.Server.IP,
		SnapshotID: in.Snapshot.SnapshotID, RulesetVersionID: in.Snapshot.RulesetVersionID,
		Findings: findings, Edges: es, Skipped: skipped,
	}, nil
}

// edgeWalkers chỉ giữ Walker của family có section ruleset runtime dùng được.
func edgeWalkers(in model.EngineInput, all map[string]*walk.Walker) map[string]*walk.Walker {
	out := map[string]*walk.Walker{}
	for fam, w := range all {
		if sectionOK(in.SectionStatus[policy.RulesetSection(fam)]) {
			out[fam] = w
		}
	}
	return out
}

// sectionOK cho biết trạng thái section đủ dùng (ok hoặc empty).
func sectionOK(status string) bool { return status == "ok" || status == "empty" }

// runPolicies chạy từng policy bật, ghi skipped khi thiếu section bắt buộc.
func runPolicies(ctx *policy.Context, cfg *policyconfig.Config, pols []policy.Policy) ([]model.Finding, []model.Skipped) {
	ordered := append([]policy.Policy(nil), pols...)
	sort.SliceStable(ordered, func(i, j int) bool { return before(cfg, ordered[i].Code(), ordered[j].Code()) })
	findings := []model.Finding{}
	skipped := []model.Skipped{}
	for _, p := range ordered {
		if !cfg.Enabled(p.Code()) {
			continue
		}
		if miss := missing(ctx.In.SectionStatus, p.Required()); len(miss) > 0 {
			skipped = append(skipped, model.Skipped{PolicyCode: p.Code(), MissingSections: miss, Reason: "required_section_unavailable"})
			continue
		}
		if miss := skipReason(ctx, p); len(miss) > 0 {
			skipped = append(skipped, model.Skipped{PolicyCode: p.Code(), MissingSections: miss, Reason: "required_section_unavailable"})
			continue
		}
		guard("policy:"+p.Code(), func() { findings = append(findings, p.Evaluate(ctx)...) })
	}
	return findings, skipped
}

// aggregateFindings chạy bước gộp ngang theo port sau khi các policy phơi lộ đã có finding (D-165); bỏ mã đã tắt trong cấu hình.
func aggregateFindings(ctx *policy.Context, cfg *policyconfig.Config, rule []model.Finding) []model.Finding {
	ctx.SetRuleFindings(rule)
	out := []model.Finding{}
	for _, f := range (&policy.AggregateExposure{}).Evaluate(ctx) {
		if cfg.Enabled(f.PolicyCode) {
			out = append(out, f)
		}
	}
	return out
}

// skipReason hỏi policy có Skipper về điều kiện bỏ qua động; policy thường không bao giờ bỏ qua ở bước này.
func skipReason(ctx *policy.Context, p policy.Policy) []model.MissingSection {
	if sk, ok := p.(policy.Skipper); ok {
		return sk.SkipReason(ctx)
	}
	return nil
}

// before so thứ tự hai policy theo cấu hình, rồi theo mã.
func before(cfg *policyconfig.Config, a, b string) bool {
	if oa, ob := cfg.Order(a), cfg.Order(b); oa != ob {
		return oa < ob
	}
	return a < b
}

// missing liệt kê các section bắt buộc không ở trạng thái ok/empty (thiếu khoá = absent).
func missing(status map[string]string, required []string) []model.MissingSection {
	var out []model.MissingSection
	for _, code := range required {
		st, ok := status[code]
		if !ok {
			st = "absent"
		}
		if !sectionOK(st) {
			out = append(out, model.MissingSection{Code: code, Status: st})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Code < out[j].Code })
	return out
}
