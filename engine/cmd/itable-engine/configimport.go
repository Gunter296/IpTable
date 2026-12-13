package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"itablev2/engine/internal/db"
	"itablev2/engine/internal/policyconfig"
)

// errDiffers báo bảng đã có cấu hình khác nội dung file (D-217: đổi cấu hình qua Web).
var errDiffers = errors.New("risk_config_version đã có cấu hình khác nội dung file; dùng Web để đổi cấu hình")

// configImportCmd chạy `itable-engine config import --file <yaml>`: bootstrap phiên bản 1 active khi bảng rỗng.
// Mã thoát: 0 ok (gồm trường hợp đã trùng), 1 file/cấu hình sai hoặc khác nội dung, 2 lỗi DB.
func configImportCmd(ctx context.Context, args []string, env func(string) string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("config import", flag.ContinueOnError)
	fs.SetOutput(stderr)
	file := fs.String("file", "", "file policy YAML")
	schemas := fs.String("schemas", env("ITABLE_SCHEMAS"), "thư mục schemas")
	if err := fs.Parse(args); err != nil || *file == "" {
		fmt.Fprintln(stderr, "lỗi tham số: cần --file <policy.yaml>")
		return 1
	}
	if *schemas == "" {
		*schemas = "schemas"
	}
	body, err := policyconfig.LoadBody(*file)
	var cfg *policyconfig.Config
	if err == nil {
		cfg, err = policyconfig.Validate(body, filepath.Join(*schemas, "policy-config.v1.schema.json"))
	}
	if err != nil {
		fmt.Fprintln(stderr, "lỗi cấu hình:", err)
		return 1
	}
	return importBody(ctx, env("ITABLE_DSN"), body, cfg.SHA256, stdout, stderr)
}

// importBody mở DB và ghi bootstrap; in kết quả hoặc lỗi.
func importBody(ctx context.Context, dsn string, body []byte, sha string, stdout, stderr io.Writer) int {
	pool, err := db.Open(ctx, dsn)
	if err != nil {
		fmt.Fprintln(stderr, "lỗi DB:", err)
		return 2
	}
	defer pool.Close()
	imported, err := bootstrap(ctx, pool, body, sha)
	switch {
	case errors.Is(err, errDiffers):
		fmt.Fprintln(stderr, err)
		return 1
	case err != nil:
		fmt.Fprintln(stderr, "lỗi DB:", err)
		return 2
	}
	fmt.Fprintf(stdout, "{\"imported\": %t, \"version\": 1}\n", imported)
	return 0
}

// bootstrap chèn phiên bản 1 active nếu bảng rỗng; trùng sha với bản active -> không làm gì; khác -> errDiffers.
func bootstrap(ctx context.Context, pool *pgxpool.Pool, body []byte, sha string) (bool, error) {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, "LOCK TABLE risk_config_version IN SHARE ROW EXCLUSIVE MODE"); err != nil {
		return false, err
	}
	var n int
	if err := tx.QueryRow(ctx, "SELECT count(*) FROM risk_config_version").Scan(&n); err != nil {
		return false, err
	}
	if n > 0 {
		return false, sameAsActive(ctx, tx, sha)
	}
	_, err = tx.Exec(ctx, `INSERT INTO risk_config_version(version, status, content, content_sha256, created_by, activated_by, activated_at)
		VALUES (1, 'active', $1::jsonb, $2, 'engine config import', 'engine config import', now())`, string(body), sha)
	if err != nil {
		return false, err
	}
	return true, tx.Commit(ctx)
}

// sameAsActive trả nil nếu content_sha256 của phiên bản active bằng sha, ngược lại errDiffers.
func sameAsActive(ctx context.Context, tx pgx.Tx, sha string) error {
	var cur string
	err := tx.QueryRow(ctx, "SELECT content_sha256 FROM risk_config_version WHERE status = 'active'").Scan(&cur)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && cur != sha) {
		return errDiffers
	}
	return err
}
