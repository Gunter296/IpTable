package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"itablev2/engine/internal/schemas"
)

const (
	inputDir    = "../../../../../testdata/engine-input"
	inputSchema = "../../../../../schemas/engine-input.v1.schema.json"
)

// TestGen_RRUnchanged: sinh lại nhóm rr phải trùng từng byte với file trong testdata.
func TestGen_RRUnchanged(t *testing.T) {
	fs, err := fixturesFor("rr")
	if err != nil || len(fs) != 14 {
		t.Fatalf("rr: %v %d", err, len(fs))
	}
	for _, f := range fs {
		got, err := render(f)
		if err != nil {
			t.Fatal(err)
		}
		want, err := os.ReadFile(filepath.Join(inputDir, f.name+".json"))
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s: khác file trong testdata (%v)", f.name, err)
		}
	}
}

// TestGen_GroupFlag: -group ch không ghi file rr-*.
func TestGen_GroupFlag(t *testing.T) {
	dir := t.TempDir()
	if err := generate("ch", dir); err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	for _, f := range files {
		if strings.HasPrefix(filepath.Base(f), "rr-") {
			t.Fatalf("nhóm ch ghi %s", f)
		}
	}
	if err := generate("zzz", dir); err == nil {
		t.Fatal("nhóm lạ phải lỗi")
	}
}

// TestGen_AllValidateSchema: mọi fixture của mọi nhóm hợp lệ engine-input schema và tên không trùng.
func TestGen_AllValidateSchema(t *testing.T) {
	sch, err := schemas.Compile(inputSchema)
	if err != nil {
		t.Fatal(err)
	}
	fs, _ := fixturesFor("all")
	seen := map[string]bool{}
	for _, f := range fs {
		if seen[f.name] {
			t.Errorf("trùng tên %s", f.name)
		}
		seen[f.name] = true
		b, err := render(f)
		if err != nil {
			t.Fatal(err)
		}
		if err := schemas.ValidateBytes(sch, b); err != nil {
			t.Errorf("%s: %v", f.name, err)
		}
	}
}
