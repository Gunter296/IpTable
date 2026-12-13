package walk

import (
	"strings"
	"testing"

	"itablev2/engine/internal/model"
)

// rl dựng một rule với verdict và điều kiện src tuỳ chọn.
func rl(pos int, kind, target string, src ...string) model.Rule {
	r := model.Rule{Position: pos, Raw: kind, OriginTag: "user", MatchPrecision: "exact",
		Fingerprint: "00000000000000" + string(rune('a'+pos/10)) + string(rune('a'+pos%10)), Occurrence: 1}
	r.Match.UnmodeledMatches = []string{}
	if len(src) > 0 {
		r.Match.Src = src
	}
	r.Verdict.Kind = kind
	if target != "" {
		t := target
		r.Verdict.Target = &t
	}
	return r
}

// bc dựng base chain.
func bc(fam, table, name, hook string, prio int, rules ...model.Rule) model.Chain {
	h, p := hook, prio
	pol := "accept"
	return model.Chain{Family: fam, Table: table, Name: name, Builtin: true, Hook: &h, Priority: &p, Policy: &pol, OriginTag: "user", Rules: rules}
}

// uc dựng user chain.
func uc(fam, table, name string, rules ...model.Rule) model.Chain {
	return model.Chain{Family: fam, Table: table, Name: name, OriginTag: "user", Rules: rules}
}

// rs gói chain vào một ruleset.
func rs(chains ...model.Chain) []model.Ruleset { return []model.Ruleset{{Chains: chains}} }

// positions trả danh sách "chain:pos" theo thứ tự visit.
func positions(vs []Visit) string {
	var out []string
	for _, v := range vs {
		out = append(out, v.Chain.Name+":"+string(rune('0'+v.Rule.Position)))
	}
	return strings.Join(out, ",")
}

func TestVisits_JumpReturn(t *testing.T) {
	w := NewWalker(rs(
		bc("ip", "filter", "INPUT", "input", 0, rl(1, "jump", "USER"), rl(2, "accept", "ACCEPT")),
		uc("ip", "filter", "USER", rl(1, "drop", "DROP", "1.2.3.4/32"), rl(2, "return", "")),
	), "ip")
	vs, warns := w.Visits("input")
	if got := positions(vs); got != "INPUT:1,USER:1,USER:2,INPUT:2" || len(warns) != 0 {
		t.Fatalf("got %s %v", got, warns)
	}
	if p := vs[1].Path; len(p) != 1 || p[0].Chain != "INPUT" || p[0].Position != 1 {
		t.Fatalf("path sai: %+v", p)
	}
	if len(vs[1].Jumps) != 1 || vs[1].Jumps[0].Position != 1 {
		t.Fatal("Jumps sai")
	}
}

func TestVisits_Goto(t *testing.T) {
	w := NewWalker(rs(
		bc("ip", "filter", "INPUT", "input", 0, rl(1, "goto", "USER"), rl(2, "accept", "ACCEPT")),
		uc("ip", "filter", "USER", rl(1, "drop", "DROP")),
	), "ip")
	vs, _ := w.Visits("input")
	if got := positions(vs); got != "INPUT:1,USER:1,INPUT:2" {
		t.Fatalf("got %s", got)
	}
	if len(vs[1].Path) != 1 {
		t.Fatal("goto vẫn ghi path")
	}
}

func TestVisits_Loop(t *testing.T) {
	w := NewWalker(rs(
		bc("ip", "filter", "INPUT", "input", 0, rl(1, "jump", "A")),
		uc("ip", "filter", "A", rl(1, "jump", "B")),
		uc("ip", "filter", "B", rl(1, "jump", "A")),
	), "ip")
	_, warns := w.Visits("input")
	if len(warns) == 0 || !strings.Contains(warns[0], "jump_loop") {
		t.Fatalf("warns %v", warns)
	}
}

func TestVisits_NftPriority(t *testing.T) {
	w := NewWalker(rs(
		bc("ip", "filter", "INPUT", "input", 0, rl(1, "accept", "ACCEPT")),
		bc("ip", "mangle", "PRE", "input", -10, rl(1, "accept", "ACCEPT")),
	), "ip")
	vs, _ := w.Visits("input")
	if len(vs) != 2 || vs[0].Chain.Name != "PRE" {
		t.Fatalf("got %s", positions(vs))
	}
}

func TestVisits_InetInBothFamilies(t *testing.T) {
	r := rs(
		bc("inet", "filter", "input", "input", 0, rl(1, "accept", "ACCEPT")),
		bc("ip", "filter", "INPUT", "input", 0, rl(2, "accept", "ACCEPT")),
	)
	for _, fam := range []string{"ip", "ip6"} {
		vs, _ := NewWalker(r, fam).Visits("input")
		found := false
		for _, v := range vs {
			if v.Chain.Family == "inet" {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s thiếu chain inet", fam)
		}
	}
	vs6, _ := NewWalker(r, "ip6").Visits("input")
	for _, v := range vs6 {
		if v.Chain.Family == "ip" {
			t.Fatal("ip6 không được thấy chain ip")
		}
	}
}

func TestBaseChains_PriorityOrder(t *testing.T) {
	w := NewWalker(rs(
		bc("ip", "filter", "INPUT", "input", 0),
		bc("ip", "mangle", "INPUT", "input", -10),
	), "ip")
	got := w.BaseChains("input")
	if len(got) != 2 || got[0].Table != "mangle" {
		t.Fatalf("thứ tự sai: %+v", got)
	}
}

func TestBaseChains_InetBothFamilies(t *testing.T) {
	r := rs(bc("inet", "filter", "input", "input", 0))
	if got := NewWalker(r, "ip6").BaseChains("input"); len(got) != 1 {
		t.Fatal("D-149: ip6 phải thấy chain inet")
	}
}

func TestBaseChains_NoChain(t *testing.T) {
	got := NewWalker(rs(), "ip").BaseChains("forward")
	if got == nil || len(got) != 0 {
		t.Fatal("phải trả slice rỗng không nil")
	}
}

func TestChain_Lookup(t *testing.T) {
	w := NewWalker(rs(uc("ip", "filter", "USER"), bc("inet", "filter", "input", "input", 0)), "ip")
	if w.Chain("filter", "USER") == nil || w.Chain("filter", "NOPE") != nil || w.Chain("filter", "input") == nil {
		t.Fatal("Chain lookup sai")
	}
}

func TestBaseChains_DefaultPriorityByTable(t *testing.T) {
	h := "input"
	raw := model.Chain{Family: "ip", Table: "raw", Name: "PREROUTING", Builtin: true, Hook: &h}
	fil := model.Chain{Family: "ip", Table: "filter", Name: "INPUT", Builtin: true, Hook: &h}
	got := NewWalker(rs(fil, raw), "ip").BaseChains("input")
	if got[0].Table != "raw" {
		t.Fatal("raw (-300) phải trước filter (0) khi thiếu priority")
	}
}
