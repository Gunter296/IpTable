package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"itablev2/engine/internal/db/testdb"
)

// writeYAML ghi nội dung YAML ra file tạm.
func writeYAML(t *testing.T, content string) string {
	p := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// importWith chạy configImportCmd với tệp file, trả mã thoát và stderr.
func importWith(t *testing.T, dsn, file string) (int, string) {
	var out, errb bytes.Buffer
	env := func(k string) string {
		return map[string]string{"ITABLE_DSN": dsn, "ITABLE_SCHEMAS": "../../../schemas"}[k]
	}
	code := configImportCmd(context.Background(), []string{"--file", file}, env, &out, &errb)
	return code, errb.String()
}

// TestImportBootstrap: bảng rỗng -> một dòng version 1 active, sha khớp canonical.
func TestImportBootstrap(t *testing.T) {
	pool, dsn := testdb.NewWithDSN(t)
	if c, e := importWith(t, dsn, "../../../config/policy.v1.yaml"); c != 0 {
		t.Fatalf("mã %d: %s", c, e)
	}
	if n := count(t, pool, "SELECT count(*) FROM risk_config_version WHERE version = 1 AND status = 'active' AND length(content_sha256) = 64 AND content ? 'sensitive_ports'"); n != 1 {
		t.Fatal("bootstrap sai")
	}
}

// TestImportIdempotent: chạy lại cùng nội dung -> vẫn một dòng, mã 0.
func TestImportIdempotent(t *testing.T) {
	pool, dsn := testdb.NewWithDSN(t)
	importWith(t, dsn, "../../../config/policy.v1.yaml")
	if c, e := importWith(t, dsn, "../../../config/policy.v1.yaml"); c != 0 {
		t.Fatalf("mã %d: %s", c, e)
	}
	if n := count(t, pool, "SELECT count(*) FROM risk_config_version"); n != 1 {
		t.Fatalf("dòng=%d", n)
	}
}

// TestImportRefusesWhenDiffers: bảng đã có config khác nội dung -> mã 1, không đổi.
func TestImportRefusesWhenDiffers(t *testing.T) {
	pool, dsn := testdb.NewWithDSN(t)
	importWith(t, dsn, "../../../config/policy.v1.yaml")
	c, e := importWith(t, dsn, writeYAML(t, "version: \"9.9\"\n"))
	if c != 1 {
		t.Fatalf("mã %d, want 1", c)
	}
	if !bytes.Contains([]byte(e), []byte("Web")) {
		t.Fatalf("thiếu hướng dẫn dùng Web: %s", e)
	}
	if n := count(t, pool, "SELECT count(*) FROM risk_config_version"); n != 1 {
		t.Fatalf("dòng=%d", n)
	}
}

// TestImportInvalidYamlExit1: YAML sai schema -> mã 1, không ghi.
func TestImportInvalidYamlExit1(t *testing.T) {
	pool, dsn := testdb.NewWithDSN(t)
	if c, _ := importWith(t, dsn, writeYAML(t, "policies: {}\n")); c != 1 {
		t.Fatalf("mã %d, want 1", c)
	}
	if n := count(t, pool, "SELECT count(*) FROM risk_config_version"); n != 0 {
		t.Fatalf("dòng=%d", n)
	}
}
