// Package testdb dựng schema tạm trong PostgreSQL thật (ITABLE_TEST_DSN) cho test; skip khi thiếu DSN.
package testdb

import (
	"context"
	"fmt"
	"math/rand"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Env là tên biến môi trường chứa DSN của DB test.
const Env = "ITABLE_TEST_DSN"

// repoRoot trả thư mục gốc repo (tính từ vị trí file này).
func repoRoot() string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "..", "..", "..")
}

// New tạo schema tạm, chạy mọi db/migrations/*.sql, trả pool có search_path trỏ vào schema đó.
func New(t *testing.T) *pgxpool.Pool {
	pool, _ := NewWithDSN(t)
	return pool
}

// NewWithDSN như New nhưng trả thêm DSN (đã gắn search_path) để test lệnh CLI tự mở kết nối.
func NewWithDSN(t *testing.T) (*pgxpool.Pool, string) {
	t.Helper()
	base := os.Getenv(Env)
	if base == "" {
		t.Skip("thiếu " + Env + " (không có PostgreSQL test)")
	}
	ctx := context.Background()
	schema := fmt.Sprintf("t_%08x", rand.Uint32())
	admin, err := pgxpool.New(ctx, base)
	if err != nil {
		t.Fatalf("kết nối admin: %v", err)
	}
	mustExec(t, admin, "CREATE SCHEMA "+schema)
	dsn := withSearchPath(t, base, schema)
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatalf("kết nối test: %v", err)
	}
	t.Cleanup(func() {
		pool.Close()
		_, _ = admin.Exec(ctx, "DROP SCHEMA "+schema+" CASCADE")
		admin.Close()
	})
	migrate(t, pool)
	return pool, dsn
}

// withSearchPath thêm tham số search_path vào DSN dạng URL.
func withSearchPath(t *testing.T, dsn, schema string) string {
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatalf("DSN sai: %v", err)
	}
	q := u.Query()
	q.Set("search_path", schema)
	u.RawQuery = q.Encode()
	return u.String()
}

// migrate chạy các file migration theo thứ tự tên.
func migrate(t *testing.T, pool *pgxpool.Pool) {
	files, err := filepath.Glob(filepath.Join(repoRoot(), "db", "migrations", "*.sql"))
	if err != nil || len(files) == 0 {
		t.Fatalf("không thấy migration: %v", err)
	}
	sort.Strings(files)
	for _, f := range files {
		LoadSQL(t, pool, f)
	}
}

// LoadSQL chạy một file SQL (nhiều câu lệnh) trên pool.
func LoadSQL(t *testing.T, pool *pgxpool.Pool, path string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("đọc %s: %v", path, err)
	}
	mustExec(t, pool, string(b))
}

// mustExec chạy một câu SQL không tham số, lỗi thì fail test.
func mustExec(t *testing.T, pool *pgxpool.Pool, sql string) {
	t.Helper()
	if _, err := pool.Exec(context.Background(), sql); err != nil {
		t.Fatalf("SQL lỗi: %v", err)
	}
}
