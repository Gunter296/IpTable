// Package configrepo đọc cấu hình rủi ro theo phiên bản từ bảng risk_config_version (D-217).
package configrepo

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"itablev2/engine/internal/policyconfig"
)

// Các lỗi cấu hình; cả bốn tương ứng mã thoát 1.
var (
	ErrNoActiveConfig = errors.New("không có phiên bản cấu hình active")
	ErrConfigDraft    = errors.New("phiên bản cấu hình là draft")
	ErrConfigNotFound = errors.New("không thấy phiên bản cấu hình")
	ErrConfigInvalid  = errors.New("nội dung cấu hình sai schema")
)

// ConfigRef là một phiên bản cấu hình đã nạp và kiểm tra.
type ConfigRef struct {
	ID      int64
	Version int
	Status  string
	Config  *policyconfig.Config
}

// Load nạp phiên bản version (nil = phiên bản active), từ chối draft và nội dung sai schema.
func Load(ctx context.Context, pool *pgxpool.Pool, schemaPath string, version *int) (ConfigRef, error) {
	var ref ConfigRef
	var content []byte
	if err := query(ctx, pool, version).Scan(&ref.ID, &ref.Version, &ref.Status, &content); err != nil {
		return ref, missing(err, version)
	}
	if ref.Status == "draft" {
		return ref, fmt.Errorf("%w (version %d)", ErrConfigDraft, ref.Version)
	}
	cfg, err := policyconfig.Validate(content, schemaPath)
	if err != nil {
		return ref, fmt.Errorf("%w: %v", ErrConfigInvalid, err)
	}
	ref.Config = cfg
	return ref, nil
}

// query chọn dòng theo version hoặc theo status = active.
func query(ctx context.Context, pool *pgxpool.Pool, version *int) pgx.Row {
	const cols = "SELECT config_version_id, version, status, content::text FROM risk_config_version "
	if version == nil {
		return pool.QueryRow(ctx, cols+"WHERE status = 'active'")
	}
	return pool.QueryRow(ctx, cols+"WHERE version = $1", *version)
}

// missing đổi lỗi "không có dòng" thành lỗi cấu hình tương ứng; lỗi khác giữ nguyên (lỗi DB).
func missing(err error, version *int) error {
	if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if version == nil {
		return ErrNoActiveConfig
	}
	return fmt.Errorf("%w (version %d)", ErrConfigNotFound, *version)
}
