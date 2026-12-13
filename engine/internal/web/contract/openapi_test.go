package contract

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// openapiPath là đường dẫn tới docs/api/openapi.yaml tính từ thư mục gói này (gốc repo cách 4 cấp).
var openapiPath = filepath.Join("..", "..", "..", "..", "docs", "api", "openapi.yaml")

// httpMethods là các method OpenAPI được tính là một operation.
var httpMethods = map[string]bool{"get": true, "put": true, "post": true, "delete": true, "patch": true, "head": true, "options": true}

// loadOpenAPIOps đọc openapi.yaml và trả tập khoá "METHOD /path" của mọi operation.
func loadOpenAPIOps(t *testing.T) map[string]bool {
	t.Helper()
	raw, err := os.ReadFile(openapiPath)
	if err != nil {
		t.Fatalf("không đọc được %s: %v", openapiPath, err)
	}
	var doc struct {
		OpenAPI string                    `yaml:"openapi"`
		Paths   map[string]map[string]any `yaml:"paths"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("openapi.yaml không phải YAML hợp lệ: %v", err)
	}
	if !strings.HasPrefix(doc.OpenAPI, "3.0") {
		t.Errorf("openapi = %q, cần 3.0.x", doc.OpenAPI)
	}
	ops := map[string]bool{}
	for p, item := range doc.Paths {
		for m := range item {
			if httpMethods[m] {
				ops[strings.ToUpper(m)+" "+p] = true
			}
		}
	}
	return ops
}

// TestOpenAPIMatchesContract bảo đảm tài liệu OpenAPI khớp đúng tập endpoint của contract (cộng /healthz).
func TestOpenAPIMatchesContract(t *testing.T) {
	got := loadOpenAPIOps(t)
	want := map[string]bool{"GET /healthz": true}
	for _, e := range Endpoints() {
		want[e] = true
	}
	var missing, extra []string
	for k := range want {
		if !got[k] {
			missing = append(missing, k)
		}
	}
	for k := range got {
		if !want[k] {
			extra = append(extra, k)
		}
	}
	sort.Strings(missing)
	sort.Strings(extra)
	if len(missing) > 0 {
		t.Errorf("openapi.yaml thiếu %d endpoint: %v", len(missing), missing)
	}
	if len(extra) > 0 {
		t.Errorf("openapi.yaml thừa %d endpoint không có trong contract: %v", len(extra), extra)
	}
}
