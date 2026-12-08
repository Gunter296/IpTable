package db_test

import (
	"context"
	"testing"

	"itablev2/engine/internal/db"
	"itablev2/engine/internal/db/testdb"
)

// TestMigrationsApply kiểm tra schema đã dựng đủ bảng cần cho Engine.
func TestMigrationsApply(t *testing.T) {
	pool := testdb.New(t)
	ctx := context.Background()
	for _, tbl := range []string{"engine_run", "edge", "capture_check", "risk_config_version", "snapshot_ruleset"} {
		var n int
		err := pool.QueryRow(ctx, "SELECT count(*) FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = $1", tbl).Scan(&n)
		if err != nil || n != 1 {
			t.Fatalf("bảng %s không tồn tại (n=%d, err=%v)", tbl, n, err)
		}
	}
	var n int
	err := pool.QueryRow(ctx, "SELECT count(*) FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = 'engine_run' AND column_name = 'config_version_id'").Scan(&n)
	if err != nil || n != 1 {
		t.Fatalf("engine_run thiếu cột config_version_id")
	}
}

// TestOpenBadDSN kiểm tra Open trả lỗi khi không kết nối được.
func TestOpenBadDSN(t *testing.T) {
	if _, err := db.Open(context.Background(), "postgresql://nobody@127.0.0.1:1/none?connect_timeout=2"); err == nil {
		t.Fatal("kỳ vọng lỗi với DSN sai")
	}
}
