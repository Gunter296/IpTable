package audit_test

import (
	"context"
	"testing"

	"itablev2/engine/internal/db/testdb"
	"itablev2/engine/internal/web/audit"
)

// TestWriteRows kiểm tra ghi đủ cột, actor null khi chưa đăng nhập và CHECK result.
func TestWriteRows(t *testing.T) {
	pool := testdb.New(t)
	w := &audit.Writer{Pool: pool}
	ctx := context.Background()
	if err := w.Write(ctx, audit.Entry{Action: "login", Result: audit.ResultError, IP: "10.0.0.5"}); err != nil {
		t.Fatal(err)
	}
	if err := w.Write(ctx, audit.Entry{Actor: "a", Role: "admin", Action: "x", Object: "o", Result: audit.ResultOK, IP: "not-an-ip"}); err != nil {
		t.Fatal(err)
	}
	if err := w.Write(ctx, audit.Entry{Action: "x", Result: "weird"}); err == nil {
		t.Fatal("result lạ phải bị CHECK chặn")
	}
	var actor *string
	var ip *string
	_ = pool.QueryRow(ctx, `SELECT actor, host(ip) FROM audit_log ORDER BY audit_id LIMIT 1`).Scan(&actor, &ip)
	if actor != nil || ip == nil || *ip != "10.0.0.5" {
		t.Fatalf("%v %v", actor, ip)
	}
}
