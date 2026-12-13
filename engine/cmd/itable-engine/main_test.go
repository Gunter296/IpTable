package main

import (
	"os"
	"path/filepath"
	"testing"
)

const (
	tdInput   = "../../../testdata/engine-input/minimal.json"
	tdConfig  = "../../../config/policy.v1.yaml"
	tdSchemas = "../../../schemas"
)

func TestRunEval_OK(t *testing.T) {
	out := filepath.Join(t.TempDir(), "r.json")
	if code := runEval([]string{"--input", tdInput, "--config", tdConfig, "--schemas", tdSchemas, "--out", out}); code != exitOK {
		t.Fatalf("exit %d", code)
	}
	if st, err := os.Stat(out); err != nil || st.Size() == 0 {
		t.Fatal("không ghi kết quả")
	}
}

func TestRunEval_BadInputExit2(t *testing.T) {
	bad := filepath.Join(t.TempDir(), "bad.json")
	_ = os.WriteFile(bad, []byte("{}"), 0o600)
	if code := runEval([]string{"--input", bad, "--config", tdConfig, "--schemas", tdSchemas, "--out", filepath.Join(t.TempDir(), "r.json")}); code != exitBadInput {
		t.Fatalf("exit %d, want 2", code)
	}
}

func TestRunEval_MissingArgs(t *testing.T) {
	if code := runEval([]string{"--input", tdInput}); code != exitConfig {
		t.Fatalf("exit %d, want 1", code)
	}
}
