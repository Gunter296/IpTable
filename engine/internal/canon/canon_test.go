package canon

import (
	"testing"

	"itablev2/engine/internal/model"
)

// sp trả con trỏ tới chuỗi.
func sp(s string) *string { return &s }

// baseInput dựng một EngineInput nhỏ dùng chung cho các test hash.
func baseInput() model.EngineInput {
	tcp := "tcp"
	rule := func(pos int, raw string) model.Rule {
		return model.Rule{
			Position: pos, Raw: raw, OriginTag: "user",
			Match:   model.Match{Proto: &tcp, Dport: [][2]int{{22, 22}}, UnmodeledMatches: []string{}},
			Verdict: model.Verdict{Kind: "accept"}, MatchPrecision: "exact", EffectiveMatch: "normal",
			Fingerprint: "aaaaaaaaaaaaaaaa", Occurrence: 1,
			Counters: &model.Counters{Pkts: 1, Bytes: 2}, Comment: sp("a"),
		}
	}
	hook := "input"
	zero := 0
	return model.EngineInput{
		SchemaVersion: "engine-input/1.1",
		Server:        model.Server{IP: "10.0.0.5", Manager: sp("m1"), DcimName: sp("d1")},
		Snapshot:      model.Snapshot{CollectedAt: "2026-01-01T00:00:00Z"},
		PolicyConfig:  model.PolicyConfigRef{Version: "1.0", SHA256: "abc"},
		SectionStatus: map[string]string{"ROUTES": "ok"},
		Rulesets: []model.Ruleset{{
			SchemaVersion: "canonical-ruleset/1.0", ServerIP: "10.0.0.5", CollectedAt: "2026-01-01T00:00:00Z",
			Chains: []model.Chain{
				{Family: "ip", Table: "filter", Name: "INPUT", Builtin: true, Hook: &hook, Priority: &zero, OriginTag: "user",
					Rules: []model.Rule{rule(1, `-A INPUT -p tcp --dport 22 -m comment --comment "a" -j ACCEPT`)}},
				{Family: "ip", Table: "filter", Name: "USER", OriginTag: "user", Rules: []model.Rule{}},
			},
			Sets: []model.Set{},
		}},
		Context: model.Context{
			Listens: []model.Listen{{Proto: "tcp", BindAddr: "*", Port: 22}, {Proto: "tcp", BindAddr: "*", Port: 80}},
			Routes:  []model.Route{{Family: "ip", Table: "main", Dst: sp("10.0.0.0/8")}, {Family: "ip", Table: "main", Dst: sp("172.16.0.0/12")}},
		},
		Derived: map[string]any{"k8s_node_ranges": nil},
	}
}

func TestInputHash_IgnoresVolatile(t *testing.T) {
	a := baseInput()
	b := baseInput()
	r := &b.Rulesets[0].Chains[0].Rules[0]
	r.Counters = &model.Counters{Pkts: 99, Bytes: 99}
	r.Comment = sp("b")
	r.Raw = `-A INPUT -p tcp --dport 22 -m comment --comment "b" -j ACCEPT`
	b.Snapshot.CollectedAt = "2030-01-01T00:00:00Z"
	b.Server.Manager = sp("other")
	b.Rulesets[0].CollectedAt = "2031-01-01T00:00:00Z"
	if InputHash(a, "0.1.0") != InputHash(b, "0.1.0") {
		t.Fatal("hash phải bằng nhau khi chỉ đổi dữ liệu nhiễu")
	}
}

func TestInputHash_ChangesOnRoute(t *testing.T) {
	a := baseInput()
	b := baseInput()
	b.Context.Routes = append(b.Context.Routes, model.Route{Family: "ip", Table: "main", Dst: sp("192.168.0.0/16")})
	if InputHash(a, "0.1.0") == InputHash(b, "0.1.0") {
		t.Fatal("thêm route phải đổi hash")
	}
}

func TestInputHash_OrderIndependent(t *testing.T) {
	a := baseInput()
	b := baseInput()
	l, r, c := b.Context.Listens, b.Context.Routes, b.Rulesets[0].Chains
	l[0], l[1] = l[1], l[0]
	r[0], r[1] = r[1], r[0]
	c[0], c[1] = c[1], c[0]
	if InputHash(a, "0.1.0") != InputHash(b, "0.1.0") {
		t.Fatal("đảo thứ tự listens/routes/chains không được đổi hash")
	}
}

func TestInputHash_ChangesOnPolicySha(t *testing.T) {
	a := baseInput()
	b := baseInput()
	b.PolicyConfig.SHA256 = "def"
	if InputHash(a, "0.1.0") == InputHash(b, "0.1.0") {
		t.Fatal("đổi policy sha phải đổi hash (D-217)")
	}
}

func TestInputHash_ChangesOnEngineVersion(t *testing.T) {
	a := baseInput()
	if InputHash(a, "0.1.0") == InputHash(a, "0.2.0") {
		t.Fatal("engine_version phải vào hash")
	}
}

func TestMarshal_SortedKeysNoSpace(t *testing.T) {
	b, err := Marshal(map[string]any{"b": 1, "a": []int{2}})
	if err != nil || string(b) != `{"a":[2],"b":1}` {
		t.Fatalf("got %s %v", b, err)
	}
}

func TestStripComment(t *testing.T) {
	got := StripComment(`-A X -m comment --comment "a b" -j ACCEPT`)
	if got != "-A X -j ACCEPT" {
		t.Fatalf("got %q", got)
	}
	if StripComment("-A X -j ACCEPT") != "-A X -j ACCEPT" {
		t.Fatal("không comment thì giữ nguyên")
	}
}

func TestFindingKey_Length(t *testing.T) {
	if len(FindingKey("10.0.0.5", "PUB-MGMT", "ip|filter|INPUT|abcd|1")) != 24 {
		t.Fatal("finding_key phải dài 24")
	}
}

func TestEdgeKey_NoPosition(t *testing.T) {
	k1 := EdgeKey("10.0.0.5", "input", "ip", "filter", "INPUT", "abcd", 1)
	if len(k1) != 24 || k1 != EdgeKey("10.0.0.5", "input", "ip", "filter", "INPUT", "abcd", 1) {
		t.Fatal("edge_key phải ổn định, dài 24")
	}
}

func TestRuleSubject(t *testing.T) {
	if RuleSubject("ip", "filter", "INPUT", "ab", 2) != "ip|filter|INPUT|ab|2" {
		t.Fatal("subject sai")
	}
}
