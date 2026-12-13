// Package rrtest dựng ruleset nhỏ cho test và sinh fixture rr-*.json của nhóm policy quan hệ rule.
package rrtest

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"

	"itablev2/engine/internal/model"
)

// Opt là tuỳ chọn chỉnh một rule.
type Opt func(r *model.Rule)

// RuleSpec là rule chờ gắn vào chain (position, fingerprint, occurrence được điền khi dựng).
type RuleSpec = model.Rule

// ChainSpec là chain chờ gắn vào ruleset.
type ChainSpec = model.Chain

// R dựng rule với verdict kind ("accept", "drop", "jump", ...) và tuỳ chọn.
func R(verdict string, opts ...Opt) RuleSpec {
	r := model.Rule{OriginTag: "user", MatchPrecision: "exact", EffectiveMatch: "normal", Occurrence: 1}
	r.Match.UnmodeledMatches = []string{}
	r.Verdict.Kind = verdict
	for _, o := range opts {
		o(&r)
	}
	return r
}

// Src đặt nguồn.
func Src(s ...string) Opt { return func(r *model.Rule) { r.Match.Src = s } }

// NotSrc đặt nguồn phủ định.
func NotSrc(s ...string) Opt { return func(r *model.Rule) { r.Match.Src, r.Match.SrcNeg = s, true } }

// Dst đặt đích.
func Dst(s ...string) Opt { return func(r *model.Rule) { r.Match.Dst = s } }

// Proto đặt proto.
func Proto(p string) Opt { return func(r *model.Rule) { r.Match.Proto = &p } }

// Dport đặt một dải port đích.
func Dport(lo, hi int) Opt { return func(r *model.Rule) { r.Match.Dport = [][2]int{{lo, hi}} } }

// InIf đặt interface vào.
func InIf(i string) Opt { return func(r *model.Rule) { r.Match.InIf = &i } }

// Target đặt chain đích cho jump/goto.
func Target(c string) Opt { return func(r *model.Rule) { r.Verdict.Target = &c } }

// OverApprox đánh dấu match_precision = over_approx.
func OverApprox() Opt { return func(r *model.Rule) { r.MatchPrecision = "over_approx" } }

// Origin đặt origin_tag.
func Origin(tag string) Opt { return func(r *model.Rule) { r.OriginTag = tag } }

// Base dựng base chain (policy rỗng = không có).
func Base(table, name, hook string, priority int, policy string, rules ...RuleSpec) ChainSpec {
	c := ChainSpec{Table: table, Name: name, Builtin: true, Hook: &hook, Priority: &priority, OriginTag: "user", Rules: rules}
	if policy != "" {
		c.Policy = &policy
	}
	return c
}

// User dựng chain người dùng.
func User(table, name string, rules ...RuleSpec) ChainSpec {
	return ChainSpec{Table: table, Name: name, OriginTag: "user", Rules: rules}
}

// RS dựng một ruleset iptables cho family (server mặc định 192.0.2.10), điền position, fingerprint, occurrence, raw.
func RS(family string, chains ...ChainSpec) []model.Ruleset {
	return RSFor("192.0.2.10", family, chains...)
}

// RSFor như RS nhưng chọn IP server; chain đã có Family (vd `inet`) thì giữ nguyên.
func RSFor(server, family string, chains ...ChainSpec) []model.Ruleset {
	section, scope := "IPTABLES_SAVE", ""
	if family == "ip6" {
		section, scope = "IP6TABLES_SAVE", "ipv6"
	}
	return []model.Ruleset{buildRS(server, model.Source{Backend: "iptables-legacy", Origin: "runtime", SectionCode: section, FamilyScope: scope}, family, chains)}
}

// RSNft dựng ruleset nft (backend nft, family_scope both) cho các chain đã đặt Family (ip, ip6 hoặc inet).
func RSNft(server string, chains ...ChainSpec) []model.Ruleset {
	return []model.Ruleset{buildRS(server, model.Source{Backend: "nft", Origin: "runtime", SectionCode: "NFTABLES_JSON", FamilyScope: "both"}, "ip", chains)}
}

// Inet đặt family `inet` cho chain (bảng nft inet).
func Inet(c ChainSpec) ChainSpec {
	c.Family = "inet"
	return c
}

// buildRS dựng một ruleset từ các chain, điền trường dẫn xuất.
func buildRS(server string, src model.Source, family string, chains []ChainSpec) model.Ruleset {
	out := make([]model.Chain, len(chains))
	for i, c := range chains {
		if c.Family == "" {
			c.Family = family
		}
		c.Rules = finish(c, c.Rules)
		out[i] = c
	}
	return model.Ruleset{
		SchemaVersion: "canonical-ruleset/1.0", ServerIP: server, CollectedAt: "2026-12-09T00:00:00Z", Source: src,
		CaptureQuality: model.CaptureQuality{Status: "complete"}, Chains: out, Sets: []model.Set{},
	}
}

// finish điền các trường dẫn xuất cho rule của một chain.
func finish(c ChainSpec, in []RuleSpec) []model.Rule {
	rules := make([]model.Rule, len(in))
	seen := map[string]int{}
	for i, r := range in {
		r.Position = i + 1
		r.Fingerprint = fingerprint(r)
		seen[r.Fingerprint]++
		r.Occurrence = seen[r.Fingerprint]
		r.Raw = fmt.Sprintf("-A %s #%d -j %s%s", c.Name, r.Position, r.Verdict.Kind, r.Verdict.TargetName())
		rules[i] = r
	}
	return rules
}

// fingerprint là 16 hex ổn định theo nội dung match và verdict (không theo vị trí).
func fingerprint(r model.Rule) string {
	b, _ := json.Marshal([]any{r.Match, r.Verdict, r.OriginTag, r.MatchPrecision})
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:8])
}

// OutIf đặt interface ra.
func OutIf(i string) Opt { return func(r *model.Rule) { r.Match.OutIf = &i } }

// State đặt state (conntrack).
func State(s ...string) Opt { return func(r *model.Rule) { r.Match.State = s } }

// SrcRange đặt dải nguồn `-m iprange --src-range` (chuỗi thô).
func SrcRange(raw string) Opt { return func(r *model.Rule) { r.Match.SrcRangeRaw = &raw } }

// ToDest đặt đích viết lại của rule DNAT (`--to-destination`).
func ToDest(s string) Opt {
	return func(r *model.Rule) { r.Verdict.Options = map[string]any{"to-destination": s} }
}

// Comment đặt comment của rule.
func Comment(s string) Opt { return func(r *model.Rule) { r.Comment = &s } }

// NotInIf đặt `! -i <if>`.
func NotInIf(i string) Opt { return func(r *model.Rule) { r.Match.InIf, r.Match.InIfNeg = &i, true } }
