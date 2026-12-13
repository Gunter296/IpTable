package main

import (
	"context"
	"fmt"
	"os"

	"github.com/jackc/pgx/v5/pgxpool"

	"itablev2/engine/internal/web/auth"
	"itablev2/engine/internal/web/server"
)

// bootstrapAdmin tạo tài khoản admin đầu tiên khi chưa có user: tên từ ITABLE_WEB_ADMIN_USER (mặc định "admin"),
// mật khẩu từ ITABLE_WEB_ADMIN_PASSWORD hoặc sinh ngẫu nhiên và in ra stderr đúng một lần; luôn bắt đổi mật khẩu.
func bootstrapAdmin(ctx context.Context, srv *server.Server, pool *pgxpool.Pool) error {
	svc := &auth.Service{Store: &auth.Store{Pool: pool}, Cfg: srv.Cfg, Now: srv.Deps.Now}
	gen, created, err := svc.Bootstrap(ctx, envOr("ITABLE_WEB_ADMIN_USER", "admin"), os.Getenv("ITABLE_WEB_ADMIN_PASSWORD"))
	if err != nil {
		return fmt.Errorf("tạo admin đầu tiên: %w", err)
	}
	if created && gen != "" {
		fmt.Fprintf(os.Stderr, "itable-web: đã tạo admin %q, mật khẩu tạm (chỉ hiện một lần, phải đổi khi đăng nhập): %s\n",
			envOr("ITABLE_WEB_ADMIN_USER", "admin"), gen)
	}
	return nil
}
