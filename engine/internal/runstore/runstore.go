// Package runstore tra cứu run Engine trước đó của một server (để quyết định dùng lại kết quả).
package runstore

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"itablev2/engine/internal/model"
)

// RunRef mô tả run engine gần nhất; ID là run gốc mang finding/edge (run dùng lại trỏ về gốc).
type RunRef struct {
	ID                int64
	InputHash         string
	EvaluatedPolicies []string
	Skipped           []model.Skipped
}

// LastEngineRun trả run `run_kind = 'engine'` gần nhất của server, nil nếu chưa có; run loader bị bỏ qua.
func LastEngineRun(ctx context.Context, pool *pgxpool.Pool, serverID int64) (*RunRef, error) {
	var ref RunRef
	var skipped string
	err := pool.QueryRow(ctx, `SELECT COALESCE(reused_from_run_id, run_id), COALESCE(input_hash,''),
		COALESCE(evaluated_policies, '{}'), COALESCE(skipped::text, '[]') FROM engine_run
		WHERE server_id = $1 AND run_kind = 'engine' ORDER BY run_id DESC LIMIT 1`, serverID).
		Scan(&ref.ID, &ref.InputHash, &ref.EvaluatedPolicies, &skipped)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(skipped), &ref.Skipped); err != nil {
		return nil, err
	}
	return &ref, nil
}

// Counts trả số finding và số edge của một run.
func Counts(ctx context.Context, pool *pgxpool.Pool, runID int64) (findings, edges int, err error) {
	err = pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM finding WHERE run_id = $1),
		(SELECT count(*) FROM edge WHERE run_id = $1)`, runID).Scan(&findings, &edges)
	return
}
