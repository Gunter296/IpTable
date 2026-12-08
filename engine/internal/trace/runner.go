package trace

import (
	"context"
	"net/netip"

	"itablev2/engine/internal/model"
	"itablev2/engine/internal/walk"
)

// flow là cách một chain kết thúc.
type flow int

const (
	flowNext     flow = iota // hết rule, chưa có verdict
	flowReturned             // gặp RETURN hoặc goto kết thúc
	flowTerminal             // có verdict kết thúc (accept/drop/reject)
)

// ctxCheckEvery là số rule giữa hai lần kiểm ctx.
const ctxCheckEvery = 256

// runner duyệt chain có điều kiện cho một gói; pkt có thể bị DNAT viết lại.
type runner struct {
	w       *walk.Walker
	ctx     context.Context
	steps   []Step
	reasons map[string]bool
	counter int
	pkt     Packet
	hook    string
	nat     *NATInfo
	local   map[netip.Addr]bool
	tables  map[string]bool // các table của base chain đã đi qua
	verdict string          // verdict của lần runHook gần nhất do applyPrerouting/recordPostrouting chạy
}

// newRunner tạo runner cho Walker và ctx.
func newRunner(ctx context.Context, w *walk.Walker) *runner {
	return &runner{w: w, ctx: ctx, reasons: map[string]bool{}, tables: map[string]bool{}}
}

// runHook duyệt các base chain của hook theo priority; trả accept|drop|reject. Hook không có base chain -> accept.
func (r *runner) runHook(hook string, p Packet) (string, error) {
	if err := r.ctx.Err(); err != nil {
		return "", err
	}
	r.pkt, r.hook = p, hook
	for _, c := range r.w.BaseChains(hook) {
		r.tables[c.Table] = true
		fl, v, err := r.runChain(c, 0, map[*model.Chain]bool{c: true})
		if err != nil {
			return "", err
		}
		if fl == flowTerminal && v != "accept" {
			return v, nil
		}
		if fl != flowTerminal && r.policyStep(c) {
			return "drop", nil
		}
	}
	return "accept", nil
}

// policyStep ghi Step policy khi policy của base chain là DROP (quyết định verdict); trả true nếu DROP.
// Policy ACCEPT là hành vi mặc định nên không ghi Step.
func (r *runner) policyStep(c *model.Chain) bool {
	if c.PolicyName() != "DROP" {
		return false
	}
	r.steps = append(r.steps, Step{Table: c.Table, Chain: c.Name, Hook: r.hook, Action: "policy", Certainty: "matched"})
	return true
}

// runChain duyệt các rule của chain; depth là độ sâu jump hiện tại.
func (r *runner) runChain(c *model.Chain, depth int, stack map[*model.Chain]bool) (flow, string, error) {
	for i := range c.Rules {
		rule := &c.Rules[i]
		if r.counter++; r.counter%ctxCheckEvery == 0 {
			if err := r.ctx.Err(); err != nil {
				return flowNext, "", err
			}
		}
		tri, why := matchRule(rule, r.pkt, hookCtx{Hook: r.hook})
		if tri == No {
			continue
		}
		if tri == Unknown {
			r.markUncertain(c, rule, why)
			continue
		}
		fl, v, err := r.execute(c, rule, depth, stack)
		if err != nil || fl != flowNext {
			return fl, v, err
		}
	}
	return flowNext, "", nil
}

// markUncertain ghi Step uncertain và lý do cho rule không chắc; rule được coi như không khớp.
func (r *runner) markUncertain(c *model.Chain, rule *model.Rule, why string) {
	r.steps = append(r.steps, r.step(c, rule, actionOf(rule), "uncertain"))
	r.reasons["rule:"+rule.Fingerprint] = true
	if why != "" {
		r.reasons[why] = true
	}
}

// step dựng Step cho rule.
func (r *runner) step(c *model.Chain, rule *model.Rule, action, certainty string) Step {
	return Step{RuleFP: rule.Fingerprint, Occurrence: rule.Occurrence, Table: c.Table, Chain: c.Name,
		Hook: r.hook, Position: rule.Position, Action: action, Certainty: certainty}
}

// actionOf đổi verdict của rule thành tên Action của Step.
func actionOf(rule *model.Rule) string {
	if rule.Verdict.Kind == "nat" {
		return natAction(rule)
	}
	return rule.Verdict.Kind
}

// execute thực thi verdict của rule đã khớp chắc chắn.
func (r *runner) execute(c *model.Chain, rule *model.Rule, depth int, stack map[*model.Chain]bool) (flow, string, error) {
	switch rule.Verdict.Kind {
	case "accept", "drop", "reject":
		r.steps = append(r.steps, r.step(c, rule, rule.Verdict.Kind, "matched"))
		return flowTerminal, rule.Verdict.Kind, nil
	case "return":
		r.steps = append(r.steps, r.step(c, rule, "return", "matched"))
		return flowReturned, "", nil
	case "jump", "goto":
		return r.follow(c, rule, depth, stack)
	case "nat":
		if r.applyNat(c, rule) {
			return flowReturned, "", nil
		}
	}
	return flowNext, "", nil
}

// follow đi vào chain đích của jump/goto; kiểm vòng lặp và độ sâu.
func (r *runner) follow(c *model.Chain, rule *model.Rule, depth int, stack map[*model.Chain]bool) (flow, string, error) {
	kind := rule.Verdict.Kind
	target := r.w.Chain(c.Table, rule.Verdict.TargetName())
	if target == nil {
		return flowNext, "", nil
	}
	if stack[target] {
		r.reasons["jump_loop:"+target.Name] = true
		return flowNext, "", nil
	}
	if depth >= walk.MaxDepth {
		r.reasons["depth_limit"] = true
		return flowNext, "", nil
	}
	r.steps = append(r.steps, r.step(c, rule, kind, "matched"))
	stack[target] = true
	fl, v, err := r.runChain(target, depth+1, stack)
	delete(stack, target)
	if err != nil || fl == flowTerminal {
		return fl, v, err
	}
	if kind == "goto" {
		return flowReturned, "", nil
	}
	return flowNext, "", nil
}
