// Package contract giữ fixture hợp đồng API (42 endpoint) và so khớp hình dạng JSON (D-237).
package contract

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"testing"
)

//go:embed fixtures/contract.json
var raw []byte

// Endpoints trả danh sách khoá "METHOD /path" của hợp đồng, đã sắp xếp.
func Endpoints() []string {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		panic(err)
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// AssertShape so tập khoá và kiểu của got với fixture của endpoint (không so giá trị).
func AssertShape(t testing.TB, endpoint string, got []byte) {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	want, ok := m[endpoint]
	if !ok {
		t.Fatalf("không có fixture cho %s", endpoint)
	}
	if err := Compare(want, got); err != nil {
		t.Errorf("%s lệch hợp đồng: %v\nnhận: %s", endpoint, err, got)
	}
}

// Compare so hình dạng hai tài liệu JSON; mảng chỉ so phần tử đầu; khoá fixture có hậu tố "?" là tuỳ chọn.
func Compare(want, got []byte) error {
	var w, g any
	if err := json.Unmarshal(want, &w); err != nil {
		return fmt.Errorf("fixture: %w", err)
	}
	if err := json.Unmarshal(got, &g); err != nil {
		return fmt.Errorf("phản hồi không phải JSON: %w", err)
	}
	return cmp("$", w, g)
}

// kind trả tên kiểu JSON của một giá trị.
func kind(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case bool:
		return "bool"
	case float64:
		return "number"
	case string:
		return "string"
	case []any:
		return "array"
	}
	return "object"
}

// cmp so sánh đệ quy; null ở một phía được chấp nhận (trường nullable).
func cmp(path string, w, g any) error {
	kw, kg := kind(w), kind(g)
	if kw == "null" || kg == "null" {
		return nil
	}
	if kw != kg {
		return fmt.Errorf("%s: kiểu %s, cần %s", path, kg, kw)
	}
	switch wv := w.(type) {
	case map[string]any:
		return cmpObject(path, wv, g.(map[string]any))
	case []any:
		gv := g.([]any)
		if len(wv) > 0 && len(gv) > 0 {
			return cmp(path+"[0]", wv[0], gv[0])
		}
	}
	return nil
}

// cmpObject so tập khoá của hai object rồi đệ quy từng khoá.
func cmpObject(path string, w, g map[string]any) error {
	if len(w) == 0 { // object rỗng trong fixture = nội dung tự do (vd evidence.data)
		return nil
	}
	known := map[string]bool{}
	for k, wv := range w {
		name, optional := strings.CutSuffix(k, "?")
		known[name] = true
		gv, ok := g[name]
		if !ok {
			if optional {
				continue
			}
			return fmt.Errorf("%s: thiếu khoá %q", path, name)
		}
		if err := cmp(path+"."+name, wv, gv); err != nil {
			return err
		}
	}
	for k := range g {
		if !known[k] {
			return fmt.Errorf("%s: thừa khoá %q", path, k)
		}
	}
	return nil
}
