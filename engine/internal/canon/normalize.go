package canon

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"itablev2/engine/internal/model"
)

var commentRe = regexp.MustCompile(`\s+-m comment --comment (?:"(?:[^"\\]|\\.)*"|'[^']*'|\S+)`)

// StripComment bỏ phần `-m comment --comment "…"` khỏi dòng raw.
func StripComment(raw string) string {
	return commentRe.ReplaceAllString(raw, "")
}

// Normalize dựng đối tượng H của input_hash (spec mục 7): bỏ dữ liệu nhiễu và sắp các danh sách.
func Normalize(in model.EngineInput, engineVersion string) any {
	g := toGeneric(in)
	h := map[string]any{
		"rulesets":            normRulesets(g["rulesets"]),
		"persistent_rulesets": normRulesets(g["persistent_rulesets"]),
		"context":             normContext(g["context"]),
		"section_status":      g["section_status"],
		"policy_sha256":       in.PolicyConfig.SHA256,
		"derived":             g["derived"],
		"engine_version":      engineVersion,
	}
	return h
}

// toGeneric chuyển EngineInput sang map generic (số giữ dạng json.Number).
func toGeneric(in model.EngineInput) map[string]any {
	raw, err := json.Marshal(in)
	if err != nil {
		panic(err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		panic(err)
	}
	return m
}

// normRulesets chuẩn hoá danh sách ruleset: bỏ trường nhiễu, sắp ruleset/chain/set.
func normRulesets(v any) any {
	list, _ := v.([]any)
	out := make([]any, 0, len(list))
	for _, e := range list {
		rs := e.(map[string]any)
		delete(rs, "collected_at")
		delete(rs, "parser_version")
		chains, _ := rs["chains"].([]any)
		for _, c := range chains {
			normChain(c.(map[string]any))
		}
		sortBy(chains, "family", "table", "name")
		if sets, ok := rs["sets"].([]any); ok {
			sortBy(sets, "name")
		}
		out = append(out, rs)
	}
	sortAny(out, func(m map[string]any) string {
		src, _ := m["source"].(map[string]any)
		return keyOf(src, "origin", "section_code", "backend", "family_scope")
	})
	return out
}

// normChain bỏ counters/comment/file_line của rule và dùng raw đã bỏ comment.
func normChain(c map[string]any) {
	rules, _ := c["rules"].([]any)
	for _, r := range rules {
		rm := r.(map[string]any)
		delete(rm, "counters")
		delete(rm, "comment")
		delete(rm, "file_line")
		if raw, ok := rm["raw"].(string); ok {
			rm["raw"] = StripComment(raw)
		}
	}
}

// normContext sắp các danh sách trong context theo khoá tự nhiên.
func normContext(v any) any {
	c := v.(map[string]any)
	sortField(c, "interfaces", "name")
	if ifs, ok := c["interfaces"].([]any); ok {
		for _, i := range ifs {
			if as, ok := i.(map[string]any)["addrs"].([]any); ok {
				sortBy(as, "family", "cidr")
			}
		}
	}
	sortField(c, "routes", "family", "table", "dst", "gateway", "dev")
	sortField(c, "ip_rules", "family", "priority", "selector")
	sortField(c, "listens", "proto", "family", "bind_addr", "port", "exe")
	sortField(c, "docker_publish", "container_id", "host_ip", "host_port", "proto")
	sortField(c, "capture", "family", "table")
	if ps, ok := c["processes"].([]any); ok {
		c["processes"] = dedupe(ps, "exe", "user")
	}
	return c
}

// sortField sắp mảng ở khoá field của m theo các khoá keys.
func sortField(m map[string]any, field string, keys ...string) {
	if l, ok := m[field].([]any); ok {
		sortBy(l, keys...)
	}
}

// dedupe sắp theo keys và loại phần tử trùng.
func dedupe(l []any, keys ...string) []any {
	sortBy(l, keys...)
	out := make([]any, 0, len(l))
	last := ""
	for i, e := range l {
		k := keyOf(e.(map[string]any), keys...)
		if i == 0 || k != last {
			out = append(out, e)
		}
		last = k
	}
	return out
}

// sortBy sắp mảng object theo tổ hợp các khoá.
func sortBy(l []any, keys ...string) {
	sortAny(l, func(m map[string]any) string { return keyOf(m, keys...) })
}

// sortAny sắp mảng object theo hàm khoá (ổn định).
func sortAny(l []any, key func(map[string]any) string) {
	sort.SliceStable(l, func(i, j int) bool {
		return key(l[i].(map[string]any)) < key(l[j].(map[string]any))
	})
}

// keyOf ghép giá trị các khoá của m thành một chuỗi so sánh; số được đệm để sắp đúng thứ tự số.
func keyOf(m map[string]any, keys ...string) string {
	parts := make([]string, len(keys))
	for i, k := range keys {
		switch x := m[k].(type) {
		case nil:
			parts[i] = ""
		case json.Number:
			parts[i] = fmt.Sprintf("%020s", x.String())
		default:
			parts[i] = fmt.Sprint(x)
		}
	}
	return strings.Join(parts, "\x00")
}
