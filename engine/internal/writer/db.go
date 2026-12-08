// Package writer ghi kết quả Engine vào DB trong một transaction (DbResultWriter, spec DB-run mục 6).
package writer

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"itablev2/engine/internal/configrepo"
	"itablev2/engine/internal/model"
	"itablev2/engine/internal/runstore"
)

// SnapshotRef định danh snapshot đang đánh giá và trạng thái section (để ghi issues).
type SnapshotRef struct {
	ServerID         int64
	SnapshotID       int64
	RulesetVersionID *int64
	SectionStatus    map[string]string
}

// runRow là các giá trị của một dòng engine_run.
type runRow struct {
	inputHash, engineVersion string
	reusedFrom               *int64
	skipped                  []model.Skipped
	evaluated                []string
	issues                   any
}

// Write ghi run mới (engine_run + finding + edge + eval_status) trong một transaction và trả run_id.
func Write(ctx context.Context, pool *pgxpool.Pool, snap SnapshotRef, res model.EngineResult, evaluated []string, cfg configrepo.ConfigRef) (int64, error) {
	row := runRow{inputHash: res.InputHash, engineVersion: res.EngineVersion, skipped: res.Skipped, evaluated: evaluated,
		issues: buildIssues(res.Skipped, snap.SectionStatus)}
	return inTx(ctx, pool, func(tx pgx.Tx) (int64, error) {
		id, err := insertRun(ctx, tx, snap, row, cfg)
		if err != nil {
			return 0, err
		}
		if err := insertFindings(ctx, tx, id, res.Findings); err != nil {
			return 0, err
		}
		if err := insertEdges(ctx, tx, id, res.Edges); err != nil {
			return 0, err
		}
		if cfg.Status == "active" {
			err = updateEvalStatus(ctx, tx, snap, res.Findings)
		}
		return id, err
	})
}

// WriteReused ghi một dòng engine_run mới trỏ về run gốc, không có finding/edge (spec mục 4 bước 4).
func WriteReused(ctx context.Context, pool *pgxpool.Pool, snap SnapshotRef, from runstore.RunRef, cfg configrepo.ConfigRef) (int64, error) {
	src := from.ID
	row := runRow{inputHash: from.InputHash, reusedFrom: &src, skipped: from.Skipped, evaluated: from.EvaluatedPolicies,
		issues: buildIssues(from.Skipped, snap.SectionStatus)}
	return inTx(ctx, pool, func(tx pgx.Tx) (int64, error) { return insertRun(ctx, tx, snap, row, cfg) })
}

// inTx chạy fn trong transaction: commit nếu fn thành công, ngược lại rollback.
func inTx(ctx context.Context, pool *pgxpool.Pool, fn func(pgx.Tx) (int64, error)) (int64, error) {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	id, err := fn(tx)
	if err != nil {
		return 0, err
	}
	return id, tx.Commit(ctx)
}

// insertRun chèn dòng engine_run và trả run_id; engine_version của run dùng lại lấy từ run gốc.
func insertRun(ctx context.Context, tx pgx.Tx, snap SnapshotRef, r runRow, cfg configrepo.ConfigRef) (int64, error) {
	skipped, err := json.Marshal(nonNilSkipped(r.skipped))
	if err != nil {
		return 0, err
	}
	issues, err := json.Marshal(r.issues)
	if err != nil {
		return 0, err
	}
	if r.evaluated == nil {
		r.evaluated = []string{}
	}
	var id int64
	err = tx.QueryRow(ctx, `INSERT INTO engine_run(server_id, snapshot_id, ruleset_version_id, input_hash, engine_version,
		policy_set_version, run_kind, reused_from_run_id, skipped, evaluated_policies, issues, config_version_id)
		VALUES ($1,$2,$3,$4,COALESCE(NULLIF($5,''), (SELECT engine_version FROM engine_run WHERE run_id = $8)),$6,'engine',$8,
		$9::jsonb,$7,$10::jsonb,$11) RETURNING run_id`,
		snap.ServerID, snap.SnapshotID, snap.RulesetVersionID, r.inputHash, r.engineVersion, cfg.Config.SHA256,
		r.evaluated, r.reusedFrom, string(skipped), string(issues), cfg.ID).Scan(&id)
	if err != nil {
		return 0, fmt.Errorf("ghi engine_run: %w", err)
	}
	return id, nil
}

// nonNilSkipped đổi nil thành slice rỗng để JSON ra [] thay vì null.
func nonNilSkipped(s []model.Skipped) []model.Skipped {
	if s == nil {
		return []model.Skipped{}
	}
	return s
}

// buildIssues gộp policy bị bỏ qua và section không ok/empty (spec mục 6).
func buildIssues(skipped []model.Skipped, status map[string]string) map[string]any {
	secs := []map[string]string{}
	codes := make([]string, 0, len(status))
	for code := range status {
		codes = append(codes, code)
	}
	sort.Strings(codes)
	for _, code := range codes {
		if st := status[code]; st != "ok" && st != "empty" {
			secs = append(secs, map[string]string{"code": code, "status": st})
		}
	}
	return map[string]any{"skipped": nonNilSkipped(skipped), "sections": secs}
}
