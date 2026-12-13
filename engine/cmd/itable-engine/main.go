// Command itable-engine: `eval` chạy trên file JSON (test/golden), `run` đọc/ghi DB, `config import` nạp cấu hình bootstrap.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"itablev2/engine/internal/adapter"
	"itablev2/engine/internal/canon"
	"itablev2/engine/internal/evaluator"
	"itablev2/engine/internal/policyconfig"
)

// Mã thoát của CLI.
const (
	exitOK       = 0
	exitConfig   = 1
	exitBadInput = 2
)

// main điều phối lệnh con: eval (JSON), run (DB), config import (bootstrap cấu hình).
func main() {
	ctx := context.Background()
	if len(os.Args) >= 2 {
		switch {
		case os.Args[1] == "eval":
			os.Exit(runEval(os.Args[2:]))
		case os.Args[1] == "run":
			os.Exit(runCmd(ctx, os.Args[2:], os.Getenv, os.Stdout, os.Stderr))
		case len(os.Args) >= 3 && os.Args[1] == "config" && os.Args[2] == "import":
			os.Exit(configImportCmd(ctx, os.Args[3:], os.Getenv, os.Stdout, os.Stderr))
		}
	}
	fmt.Fprintln(os.Stderr, "usage: itable-engine eval --input <file> --config <policy.yaml> --schemas <dir> --out <file>\n"+
		"       itable-engine run --snapshot-id <id> [--config-version <n>] [--force]\n"+
		"       itable-engine config import --file <policy.yaml>")
	os.Exit(exitConfig)
}

// evalArgs là tham số của lệnh eval.
type evalArgs struct{ input, config, schemas, out string }

// parseEval đọc cờ của lệnh eval.
func parseEval(args []string) (evalArgs, error) {
	var a evalArgs
	fs := flag.NewFlagSet("eval", flag.ContinueOnError)
	fs.StringVar(&a.input, "input", "", "file engine-input JSON")
	fs.StringVar(&a.config, "config", "", "file policy YAML")
	fs.StringVar(&a.schemas, "schemas", "", "thư mục schemas")
	fs.StringVar(&a.out, "out", "", "file kết quả")
	if err := fs.Parse(args); err != nil {
		return a, err
	}
	if a.input == "" || a.config == "" || a.schemas == "" || a.out == "" {
		return a, fmt.Errorf("thiếu tham số --input/--config/--schemas/--out")
	}
	return a, nil
}

// runEval chạy eval và trả mã thoát: 0 ok, 1 lỗi cấu hình/tham số, 2 input sai schema.
func runEval(args []string) int {
	a, err := parseEval(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, "lỗi:", err)
		return exitConfig
	}
	cfg, err := policyconfig.Load(a.config, filepath.Join(a.schemas, "policy-config.v1.schema.json"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "lỗi cấu hình:", err)
		return exitConfig
	}
	in, err := adapter.NewJsonInputAdapter(a.input, filepath.Join(a.schemas, "engine-input.v1.schema.json")).Load()
	if err != nil {
		fmt.Fprintln(os.Stderr, "input sai:", err)
		return exitBadInput
	}
	res, err := evaluator.Evaluate(in, cfg, evaluator.EngineVersion)
	if err != nil {
		fmt.Fprintln(os.Stderr, "lỗi đánh giá:", err)
		return exitConfig
	}
	b, err := canon.Marshal(res)
	if err == nil {
		err = os.WriteFile(a.out, append(b, '\n'), 0o644)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "lỗi ghi kết quả:", err)
		return exitConfig
	}
	return exitOK
}
