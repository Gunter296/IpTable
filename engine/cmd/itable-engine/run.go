package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"runtime/debug"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"itablev2/engine/internal/adapter"
	"itablev2/engine/internal/canon"
	"itablev2/engine/internal/configrepo"
	"itablev2/engine/internal/db"
	"itablev2/engine/internal/evaluator"
	"itablev2/engine/internal/model"
	"itablev2/engine/internal/policy"
	"itablev2/engine/internal/runstore"
	"itablev2/engine/internal/writer"
)

// Mã thoát của lệnh run (spec DB-run mục 3).
const (
	runOK      = 0
	runBadIn   = 1
	runDBErr   = 2
	runEvalErr = 3
)

// runArgs là tham số của lệnh run.
type runArgs struct {
	snapshotID int64
	configVer  int
	hasVer     bool
	force      bool
	schemas    string
}

// runResult là JSON một dòng ở stdout (spec mục 3).
type runResult struct {
	RunID             int64           `json:"run_id"`
	Reused            bool            `json:"reused"`
	ReusedFromRunID   *int64          `json:"reused_from_run_id"`
	ConfigVersion     int             `json:"config_version"`
	EvaluatedPolicies []string        `json:"evaluated_policies"`
	Skipped           []model.Skipped `json:"skipped"`
	Findings          int             `json:"findings"`
	Edges             int             `json:"edges"`
}

// failure gắn mã thoát, bước lỗi và stack (khi panic) với lỗi để runCmd in dòng cuối stderr (D-281).
type failure struct {
	code  int
	err   error
	stage string
	stack string
}

// dbFail là lỗi DB (mã 2) ở bước `stage`.
func dbFail(stage string, err error) *failure {
	return &failure{code: runDBErr, err: fmt.Errorf("lỗi DB: %w", err), stage: stage}
}

// parseRun đọc cờ của lệnh run; env cấp mặc định cho --schemas (ITABLE_SCHEMAS).
func parseRun(args []string, env func(string) string, stderr io.Writer) (runArgs, error) {
	var a runArgs
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Int64Var(&a.snapshotID, "snapshot-id", 0, "snapshot cần đánh giá")
	fs.IntVar(&a.configVer, "config-version", 0, "phiên bản cấu hình (bỏ trống = active)")
	fs.BoolVar(&a.force, "force", false, "bỏ qua so input_hash")
	fs.StringVar(&a.schemas, "schemas", env("ITABLE_SCHEMAS"), "thư mục schemas")
	if err := fs.Parse(args); err != nil {
		return a, err
	}
	fs.Visit(func(f *flag.Flag) { a.hasVer = a.hasVer || f.Name == "config-version" })
	if a.snapshotID <= 0 {
		return a, errors.New("thiếu --snapshot-id")
	}
	if a.schemas == "" {
		a.schemas = "schemas"
	}
	return a, nil
}

// runCmd chạy `itable-engine run`: stdout một dòng JSON, log JSON từng bước ở stderr; lỗi thì dòng stderr cuối là
// `{"msg":"run failed","stage",...,"error",...,"stack",...}` để Loader ghi vào nhật ký lỗi (D-281). Trả mã thoát.
func runCmd(ctx context.Context, args []string, env func(string) string, stdout, stderr io.Writer) int {
	log := slog.New(slog.NewJSONHandler(stderr, nil)).With("component", "itable-engine")
	a, err := parseRun(args, env, stderr)
	if err != nil {
		log.Error("run failed", "stage", "args", "error", "lỗi tham số: "+err.Error(), "exit_code", runBadIn)
		return runBadIn
	}
	log = log.With("snapshot_id", a.snapshotID)
	started := time.Now()
	res, fail := execRun(ctx, a, env("ITABLE_DSN"), log)
	if fail != nil {
		attrs := []any{"stage", fail.stage, "error", fail.err.Error(), "exit_code", fail.code, "duration_ms", time.Since(started).Milliseconds()}
		if fail.stack != "" {
			attrs = append(attrs, "stack", fail.stack)
		}
		log.Error("run failed", attrs...)
		return fail.code
	}
	log.Info("run done", "run_id", res.RunID, "reused", res.Reused, "findings", res.Findings, "edges", res.Edges,
		"duration_ms", time.Since(started).Milliseconds())
	b, _ := json.Marshal(res)
	fmt.Fprintln(stdout, string(b))
	return runOK
}

// execRun mở DB, nạp config + input rồi đánh giá hoặc dùng lại; ghi log từng bước vào `log`.
func execRun(ctx context.Context, a runArgs, dsn string, log *slog.Logger) (runResult, *failure) {
	pool, err := db.Open(ctx, dsn)
	if err != nil {
		return runResult{}, dbFail("db.open", err)
	}
	defer pool.Close()
	var ver *int
	if a.hasVer {
		ver = &a.configVer
	}
	cfg, err := configrepo.Load(ctx, pool, filepath.Join(a.schemas, "policy-config.v1.schema.json"), ver)
	if err != nil {
		return runResult{}, classify(err, "lỗi cấu hình", "config")
	}
	log.Info("config loaded", "config_version", cfg.Version)
	in, err := adapter.DbInputAdapter{Pool: pool}.Load(ctx, a.snapshotID, cfg)
	if err != nil {
		return runResult{}, classify(err, "input sai", "input")
	}
	log.Info("input loaded", "server", in.Server.IP, "rulesets", len(in.Rulesets), "sections", len(in.SectionStatus))
	return decide(ctx, pool, a, in, cfg, log)
}

// classify map lỗi về mã thoát: lỗi cấu hình/snapshot -> 1, còn lại (DB) -> 2; `stage` là bước gây lỗi.
func classify(err error, label, stage string) *failure {
	for _, e := range []error{configrepo.ErrNoActiveConfig, configrepo.ErrConfigDraft, configrepo.ErrConfigNotFound,
		configrepo.ErrConfigInvalid, adapter.ErrSnapshotNotFound, adapter.ErrCollectionFailed} {
		if errors.Is(err, e) {
			return &failure{code: runBadIn, err: fmt.Errorf("%s: %w", label, err), stage: stage}
		}
	}
	return dbFail(stage, err)
}

// decide so input_hash với run engine trước: trùng -> ghi run dùng lại, khác -> đánh giá và ghi mới.
func decide(ctx context.Context, pool *pgxpool.Pool, a runArgs, in model.EngineInput, cfg configrepo.ConfigRef, log *slog.Logger) (runResult, *failure) {
	snap := writer.SnapshotRef{SnapshotID: a.snapshotID, SectionStatus: in.SectionStatus}
	if err := pool.QueryRow(ctx, "SELECT server_id FROM snapshot WHERE snapshot_id = $1", a.snapshotID).Scan(&snap.ServerID); err != nil {
		return runResult{}, dbFail("db.snapshot", err)
	}
	if in.Snapshot.RulesetVersionID != nil {
		v := int64(*in.Snapshot.RulesetVersionID)
		snap.RulesetVersionID = &v
	}
	hash := canon.InputHash(in, evaluator.EngineVersion)
	prev, err := runstore.LastEngineRun(ctx, pool, snap.ServerID)
	if err != nil {
		return runResult{}, dbFail("db.last_run", err)
	}
	if prev != nil && !a.force && prev.InputHash == hash {
		log.Info("input unchanged, reuse", "reused_from_run_id", prev.ID)
		return reuse(ctx, pool, snap, *prev, cfg)
	}
	return evaluate(ctx, pool, snap, in, cfg, log)
}

// reuse ghi run dùng lại và dựng kết quả từ run gốc.
func reuse(ctx context.Context, pool *pgxpool.Pool, snap writer.SnapshotRef, prev runstore.RunRef, cfg configrepo.ConfigRef) (runResult, *failure) {
	id, err := writer.WriteReused(ctx, pool, snap, prev, cfg)
	if err != nil {
		return runResult{}, dbFail("reuse.write", err)
	}
	f, e, err := runstore.Counts(ctx, pool, prev.ID)
	if err != nil {
		return runResult{}, dbFail("reuse.counts", err)
	}
	src := prev.ID
	return runResult{RunID: id, Reused: true, ReusedFromRunID: &src, ConfigVersion: cfg.Version,
		EvaluatedPolicies: nonNil(prev.EvaluatedPolicies), Skipped: nonNilSkipped(prev.Skipped), Findings: f, Edges: e}, nil
}

// evaluate chạy lõi (bắt panic -> mã 3, kèm bước/policy và stack) rồi ghi kết quả.
func evaluate(ctx context.Context, pool *pgxpool.Pool, snap writer.SnapshotRef, in model.EngineInput, cfg configrepo.ConfigRef, log *slog.Logger) (res runResult, fail *failure) {
	defer func() {
		if r := recover(); r != nil {
			fail = panicFailure(r)
		}
	}()
	t := time.Now()
	out, err := evaluator.Evaluate(in, cfg.Config, evaluator.EngineVersion)
	if err != nil {
		stage := "evaluate"
		var se *evaluator.StageError
		if errors.As(err, &se) {
			stage = se.Stage
		}
		return res, &failure{code: runEvalErr, err: fmt.Errorf("lỗi đánh giá: %w", err), stage: stage}
	}
	log.Info("evaluated", "findings", len(out.Findings), "edges", len(out.Edges), "skipped", len(out.Skipped),
		"duration_ms", time.Since(t).Milliseconds())
	evaluated := evaluatedPolicies(cfg, out.Skipped)
	id, err := writer.Write(ctx, pool, snap, out, evaluated, cfg)
	if err != nil {
		return res, dbFail("write", err)
	}
	return runResult{RunID: id, ConfigVersion: cfg.Version, EvaluatedPolicies: evaluated, Skipped: nonNilSkipped(out.Skipped),
		Findings: len(out.Findings), Edges: len(out.Edges)}, nil
}

// panicFailure đổi panic thành lỗi mã 3: lấy bước và stack từ *evaluator.StagePanic nếu có, ngược lại stack hiện tại.
func panicFailure(r any) *failure {
	stage, stack, val := "evaluate", debug.Stack(), r
	if sp, ok := r.(*evaluator.StagePanic); ok {
		stage, stack, val = sp.Stage, sp.Stack, sp.Value
	}
	return &failure{code: runEvalErr, err: fmt.Errorf("lỗi đánh giá: panic: %v", val), stage: stage, stack: string(stack)}
}

// evaluatedPolicies = policy đã đăng ký và bật trong config, trừ policy bị skipped.
func evaluatedPolicies(cfg configrepo.ConfigRef, skipped []model.Skipped) []string {
	skip := map[string]bool{}
	for _, s := range skipped {
		skip[s.PolicyCode] = true
	}
	out := []string{}
	for _, p := range policy.Registry() {
		if cfg.Config.Enabled(p.Code()) && !skip[p.Code()] {
			out = append(out, p.Code())
		}
	}
	return out
}

// nonNil đổi slice nil thành rỗng để JSON ra [].
func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// nonNilSkipped đổi slice nil thành rỗng để JSON ra [].
func nonNilSkipped(s []model.Skipped) []model.Skipped {
	if s == nil {
		return []model.Skipped{}
	}
	return s
}
