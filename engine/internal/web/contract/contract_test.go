package contract

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"

	"itablev2/engine/internal/db/testdb"
)

// TestWebMigrationApplies kiểm tra 7 bảng Web, các CHECK và ràng buộc unique bản active.
func TestWebMigrationApplies(t *testing.T) {
	pool := testdb.New(t)
	ctx := context.Background()
	for _, tb := range []string{"web_user", "web_session", "audit_log", "finding_exception",
		"risk_config_version", "host_reanalysis", "graph_layout"} {
		var n int
		if err := pool.QueryRow(ctx, "SELECT count(*) FROM "+tb).Scan(&n); err != nil {
			t.Fatalf("bảng %s: %v", tb, err)
		}
	}
	if _, err := pool.Exec(ctx, `INSERT INTO policy_def(policy_code,"group") VALUES ('X','bogus')`); err == nil {
		t.Error("CHECK policy_def.group không chặn giá trị lạ")
	}
	if _, err := pool.Exec(ctx, `INSERT INTO risk_config_version(version,status,content,content_sha256) VALUES (1,'weird','{}','x')`); err == nil {
		t.Error("CHECK risk_config_version.status không chặn")
	}
	for v := 1; v <= 2; v++ {
		_, err := pool.Exec(ctx, `INSERT INTO risk_config_version(version,status,content,content_sha256) VALUES ($1,'active','{}','x')`, v)
		if v == 2 && err == nil {
			t.Error("hai bản active phải bị unique chặn")
		}
	}
}

// TestOpenAPIValid kiểm tra file OpenAPI hợp lệ và đủ 46 cặp method+path (thêm nhật ký lỗi, D-281).
func TestOpenAPIValid(t *testing.T) {
	p := filepath.Join("..", "..", "..", "..", "schemas", "web-api.v1.yaml")
	if _, err := os.Stat(p); err != nil {
		t.Fatal(err)
	}
	doc, err := openapi3.NewLoader().LoadFromFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := doc.Validate(context.Background()); err != nil {
		t.Fatal(err)
	}
	have := map[string]bool{}
	for path, item := range doc.Paths.Map() {
		for m := range item.Operations() {
			have[m+" "+path] = true
		}
	}
	if len(have) != 46 {
		t.Errorf("OpenAPI có %d cặp, cần 46", len(have))
	}
	for _, k := range Endpoints() {
		if !have[k] {
			t.Errorf("thiếu %s trong OpenAPI", k)
		}
	}
}

// TestFixturesCoverContract kiểm tra fixture phủ đủ 46 endpoint (thêm nhật ký lỗi, D-281).
func TestFixturesCoverContract(t *testing.T) {
	if n := len(Endpoints()); n != 46 {
		t.Fatalf("fixture có %d endpoint, cần 46", n)
	}
}

// TestAssertShape kiểm tra so khoá/kiểu đệ quy.
func TestAssertShape(t *testing.T) {
	if err := Compare([]byte(`{"a":[{"b":1}],"c":"x"}`), []byte(`{"a":[{"b":9}],"c":"y"}`)); err != nil {
		t.Error(err)
	}
	if err := Compare([]byte(`{"a":1}`), []byte(`{"a":"s"}`)); err == nil {
		t.Error("khác kiểu phải lỗi")
	}
	if err := Compare([]byte(`{"a":1,"b":2}`), []byte(`{"a":1}`)); err == nil {
		t.Error("thiếu khoá phải lỗi")
	}
}

// TestCompareOptionalKeys kiểm tra khoá tuỳ chọn có hậu tố "?".
func TestCompareOptionalKeys(t *testing.T) {
	if err := Compare([]byte(`{"a":1,"b?":2}`), []byte(`{"a":1}`)); err != nil {
		t.Error(err)
	}
	if err := Compare([]byte(`{"a":1,"b?":2}`), []byte(`{"a":1,"b":3}`)); err != nil {
		t.Error(err)
	}
	if err := Compare([]byte(`{"a":1,"b?":2}`), []byte(`{"a":1,"b":"x"}`)); err == nil {
		t.Error("kiểu sai của khoá tuỳ chọn phải lỗi")
	}
}
