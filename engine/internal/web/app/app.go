// Package app nối dây toàn bộ handler Web vào một server.Server.
package app

import (
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"itablev2/engine/internal/web/assets"
	"itablev2/engine/internal/web/audit"
	"itablev2/engine/internal/web/auth"
	"itablev2/engine/internal/web/batch"
	"itablev2/engine/internal/web/errlog"
	"itablev2/engine/internal/web/finding"
	"itablev2/engine/internal/web/graph"
	"itablev2/engine/internal/web/host"
	"itablev2/engine/internal/web/ops"
	"itablev2/engine/internal/web/reanalyze"
	"itablev2/engine/internal/web/riskcfg"
	"itablev2/engine/internal/web/rule"
	"itablev2/engine/internal/web/server"
	"itablev2/engine/internal/web/trace"
	"itablev2/engine/internal/web/webcore"
)

// Build dựng Server đầy đủ; now=nil dùng time.Now.
func Build(cfg server.Config, pool *pgxpool.Pool, now func() time.Time) *server.Server {
	if now == nil {
		now = time.Now
	}
	svc := &auth.Service{Store: &auth.Store{Pool: pool}, Now: now}
	rec := &errlog.Recorder{Pool: pool}
	srv := server.New(cfg, server.Deps{Pool: pool, Sessions: svc, Audit: &audit.Writer{Pool: pool}, Now: now, ErrorLog: rec.Record})
	svc.Cfg = srv.Cfg
	auth.Register(srv, svc)
	core := &webcore.Store{Pool: pool}
	batch.Register(srv, core)
	host.Register(srv, core)
	rule.Register(srv, core)
	finding.Register(srv, core)
	trace.Register(srv, core, now)
	graph.Register(srv, core)
	ops.Register(srv, core, now)
	riskcfg.Register(srv)
	assets.Register(srv, now)
	reanalyze.Register(srv, core)
	errlog.Register(srv, core)
	return srv
}
