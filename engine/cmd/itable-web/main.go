// Lệnh itable-web: máy chủ Web (API JSON + frontend tĩnh) của ItableV2 (D-212, D-214).
package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"itablev2/engine/internal/db"
	"itablev2/engine/internal/web/app"
	"itablev2/engine/internal/web/server"
)

// main nạp cấu hình, mở DB, tạo admin đầu tiên nếu cần rồi phục vụ HTTP.
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "itable-web:", err)
		os.Exit(1)
	}
}

// run là thân của main để dễ trả lỗi.
func run() error {
	cfg := server.ConfigFromEnv()
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		return probe(probeURL(cfg.ListenAddr))
	}
	if _, err := server.NormalizeBasePath(cfg.BasePath); err != nil {
		return err
	}
	if cfg.DSN == "" {
		return fmt.Errorf("thiếu ITABLE_WEB_DSN")
	}
	if dir := envOr("ITABLE_WEB_STATIC", "static"); dir != "" {
		cfg.StaticFS = os.DirFS(dir)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	pool, err := db.Open(ctx, cfg.DSN)
	if err != nil {
		return err
	}
	defer pool.Close()
	srv := app.Build(cfg, pool, nil)
	if err := bootstrapAdmin(ctx, srv, pool); err != nil {
		return err
	}
	return serve(ctx, cfg, srv)
}

// envOr đọc biến môi trường với giá trị mặc định.
func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// serve chạy http.Server tới khi ctx bị huỷ rồi tắt êm.
func serve(ctx context.Context, cfg server.Config, h http.Handler) error {
	hs := &http.Server{Addr: cfg.ListenAddr, Handler: h, ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 5 * time.Minute, WriteTimeout: 5 * time.Minute, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 1 << 16}
	errc := make(chan error, 1)
	go func() { errc <- hs.ListenAndServe() }()
	select {
	case <-ctx.Done():
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return hs.Shutdown(sctx)
	case err := <-errc:
		return err
	}
}
