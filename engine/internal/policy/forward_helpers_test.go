package policy

import (
	"net/netip"
	"testing"

	"itablev2/engine/internal/netset"

	"itablev2/engine/internal/model"
)

// Các tuỳ chọn rule dùng thêm cho test chain-host và exposure.
func outIf(i string) ropt     { return func(r *model.Rule) { r.Match.OutIf = &i } }
func states(s ...string) ropt { return func(r *model.Rule) { r.Match.State = s } }
func dst(d ...string) ropt    { return func(r *model.Rule) { r.Match.Dst = d } }
func inIfNeg(i string) ropt {
	return func(r *model.Rule) { r.Match.InIf, r.Match.InIfNeg = &i, true }
}
func notSrc(s ...string) ropt { return func(r *model.Rule) { r.Match.Src, r.Match.SrcNeg = s, true } }

// withSysctl đặt sysctl của context rồi dựng lại Reach không cần (sysctl không ảnh hưởng reach).
func withSysctl(ctx *Context, s model.Sysctl) *Context {
	ctx.In.Context.Sysctl = s
	return ctx
}

// findingsOf lọc finding theo scope để test gọn.
func countScope(fs []model.Finding, scope string) int {
	n := 0
	for _, f := range fs {
		if f.Subject.Scope == scope {
			n++
		}
	}
	return n
}

// mustOne kiểm đúng một finding và trả về.
func mustOne(t *testing.T, fs []model.Finding) model.Finding {
	t.Helper()
	if len(fs) != 1 {
		t.Fatalf("cần đúng 1 finding, có %d: %+v", len(fs), fs)
	}
	return fs[0]
}

// mustAddr parse địa chỉ cho test.
func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }

// mustSet dựng PrefixSet từ CIDR cho test.
func mustSet(cidrs ...string) netset.PrefixSet {
	s, err := netset.FromStrings(cidrs)
	if err != nil {
		panic(err)
	}
	return s
}
