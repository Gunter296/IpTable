// Package walk duyệt chain theo hook, trả các rule theo đúng thứ tự gói tin gặp.
package walk

import (
	"fmt"
	"sort"

	"itablev2/engine/internal/model"
)

// MaxDepth là độ sâu jump tối đa.
const MaxDepth = 32

// Visit là một rule được thăm cùng đường đi từ base chain.
type Visit struct {
	Rule  *model.Rule
	Chain *model.Chain
	Path  []model.PathStep
	// Jumps là các rule jump/goto trên đường đi (cùng thứ tự với Path).
	Jumps []*model.Rule
	Order int
}

// chainKey định danh chain trong Walker.
type chainKey struct{ family, table, name string }

// Walker giữ chỉ mục chain của một family (gồm cả chain inet, D-149).
type Walker struct {
	family string
	chains []*model.Chain
	index  map[chainKey]*model.Chain
}

// NewWalker dựng Walker cho family "ip" hoặc "ip6" từ các ruleset runtime.
func NewWalker(rs []model.Ruleset, family string) *Walker {
	w := &Walker{family: family, index: map[chainKey]*model.Chain{}}
	for i := range rs {
		for j := range rs[i].Chains {
			c := &rs[i].Chains[j]
			if c.Family != family && c.Family != "inet" {
				continue
			}
			w.chains = append(w.chains, c)
			w.index[chainKey{c.Family, c.Table, c.Name}] = c
		}
	}
	return w
}

// defaultPriority là priority mặc định theo bảng iptables khi parser không điền.
func defaultPriority(table string) int {
	switch table {
	case "raw":
		return -300
	case "mangle":
		return -150
	case "nat":
		return -100
	case "security":
		return 50
	}
	return 0
}

// prio trả priority hiệu lực của base chain.
func prio(c *model.Chain) int {
	if c.Priority != nil {
		return *c.Priority
	}
	return defaultPriority(c.Table)
}

// BaseChains trả base chain của hook, sắp theo priority tăng rồi (table, name).
func (w *Walker) BaseChains(hook string) []*model.Chain {
	out := []*model.Chain{}
	for _, c := range w.chains {
		if c.Builtin && c.HookName() == hook {
			out = append(out, c)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if pi, pj := prio(out[i]), prio(out[j]); pi != pj {
			return pi < pj
		}
		if out[i].Table != out[j].Table {
			return out[i].Table < out[j].Table
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// Chain tìm chain theo (table, name) trong family của Walker, rồi trong inet; nil nếu không có.
func (w *Walker) Chain(table, name string) *model.Chain {
	if c, ok := w.index[chainKey{w.family, table, name}]; ok {
		return c
	}
	return w.index[chainKey{"inet", table, name}]
}

// lookup tìm chain đích của một lệnh jump xuất phát từ chain from.
func (w *Walker) lookup(from *model.Chain, name string) *model.Chain {
	if c, ok := w.index[chainKey{from.Family, from.Table, name}]; ok {
		return c
	}
	return w.Chain(from.Table, name)
}

// state là trạng thái một lần duyệt Visits.
type state struct {
	w      *Walker
	visits []Visit
	warns  map[string]bool
	stack  map[*model.Chain]bool
}

// Visits trả mọi rule có thể gặp ở hook (làm phẳng, theo thứ tự đánh giá) cùng các warning.
func (w *Walker) Visits(hook string) ([]Visit, []string) {
	st := &state{w: w, warns: map[string]bool{}, stack: map[*model.Chain]bool{}}
	for _, c := range w.BaseChains(hook) {
		st.walkChain(c, nil, nil)
	}
	warns := make([]string, 0, len(st.warns))
	for k := range st.warns {
		warns = append(warns, k)
	}
	sort.Strings(warns)
	return st.visits, warns
}

// walkChain thăm lần lượt rule của chain, đi vào chain đích của jump/goto.
func (st *state) walkChain(c *model.Chain, path []model.PathStep, jumps []*model.Rule) {
	st.stack[c] = true
	defer delete(st.stack, c)
	for i := range c.Rules {
		r := &c.Rules[i]
		st.visits = append(st.visits, Visit{Rule: r, Chain: c, Path: path, Jumps: jumps, Order: len(st.visits)})
		if r.Verdict.Kind == "jump" || r.Verdict.Kind == "goto" {
			st.follow(c, r, path, jumps)
		}
	}
}

// follow đi vào chain đích của rule jump/goto, kiểm tra vòng lặp và độ sâu.
func (st *state) follow(c *model.Chain, r *model.Rule, path []model.PathStep, jumps []*model.Rule) {
	target := st.w.lookup(c, r.Verdict.TargetName())
	if target == nil {
		return
	}
	if st.stack[target] {
		st.warns[fmt.Sprintf("jump_loop:%s", target.Name)] = true
		return
	}
	if len(path) >= MaxDepth {
		st.warns["depth_limit"] = true
		return
	}
	np := append(append([]model.PathStep(nil), path...), model.PathStep{Chain: c.Name, Position: r.Position})
	nj := append(append([]*model.Rule(nil), jumps...), r)
	st.walkChain(target, np, nj)
}
