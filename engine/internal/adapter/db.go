package adapter

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"itablev2/engine/internal/configrepo"
	"itablev2/engine/internal/model"
)

// Các lỗi của DbInputAdapter (mã thoát 1 của lệnh run).
var (
	ErrSnapshotNotFound = errors.New("snapshot không tồn tại")
	ErrCollectionFailed = errors.New("snapshot COLLECTION_FAILED")
)

// DbInputAdapter dựng EngineInput từ DB cho một snapshot (spec DB-run mục 5); chỉ đọc.
type DbInputAdapter struct{ Pool *pgxpool.Pool }

// snapInfo là dòng snapshot + server cần để đọc các bảng khác.
type snapInfo struct {
	id          int64
	serverID    int64
	manifestID  *int64
	collectedAt time.Time
	status      string
	server      model.Server
}

// dbLoad giữ ngữ cảnh của một lần Load (pool, snapshot, manifest) để các hàm đọc không phải truyền lại.
type dbLoad struct {
	ctx      context.Context
	pool     *pgxpool.Pool
	snap     snapInfo
	sections map[string]sectionRef
}

// Load đọc snapshot snapshotID và dựng EngineInput, đặt PolicyConfig từ cfg.
func (a DbInputAdapter) Load(ctx context.Context, snapshotID int64, cfg configrepo.ConfigRef) (model.EngineInput, error) {
	var in model.EngineInput
	snap, err := readSnapshot(ctx, a.Pool, snapshotID)
	if err != nil {
		return in, err
	}
	l := &dbLoad{ctx: ctx, pool: a.Pool, snap: snap}
	if l.sections, err = l.readManifest(); err != nil {
		return in, err
	}
	return l.build(cfg)
}

// build ghép mọi phần của EngineInput.
func (l *dbLoad) build(cfg configrepo.ConfigRef) (model.EngineInput, error) {
	in := model.EngineInput{SchemaVersion: "engine-input/1.1", Server: l.snap.server,
		Derived: map[string]any{"k8s_node_ranges": nil}}
	id := int(l.snap.id)
	in.Snapshot = model.Snapshot{SnapshotID: &id, CollectedAt: l.snap.collectedAt.UTC().Format("2006-01-02T15:04:05Z")}
	in.PolicyConfig = model.PolicyConfigRef{Version: cfg.Config.Version, SHA256: cfg.Config.SHA256}
	metas, err := l.readRulesetMetas()
	if err != nil {
		return in, err
	}
	if err := l.fillRulesets(&in, metas); err != nil {
		return in, err
	}
	in.SectionStatus = l.sectionStatus(metas)
	if in.Context, err = l.readContext(); err != nil {
		return in, err
	}
	return in, nil
}

// readSnapshot đọc snapshot và server; không thấy -> ErrSnapshotNotFound, collection_failed -> ErrCollectionFailed.
func readSnapshot(ctx context.Context, pool *pgxpool.Pool, id int64) (snapInfo, error) {
	s := snapInfo{id: id}
	err := pool.QueryRow(ctx, `SELECT s.server_id, s.manifest_id, s.collected_at, s.status, host(v.ip),
		v.dcim_name, v.manager, v.os_name, v.os_version, v.kernel_release, v.arch
		FROM snapshot s JOIN server v USING (server_id) WHERE s.snapshot_id = $1`, id).Scan(
		&s.serverID, &s.manifestID, &s.collectedAt, &s.status, &s.server.IP, &s.server.DcimName, &s.server.Manager,
		&s.server.OSName, &s.server.OSVersion, &s.server.KernelRelease, &s.server.Arch)
	if errors.Is(err, pgx.ErrNoRows) {
		return s, fmt.Errorf("%w: %d", ErrSnapshotNotFound, id)
	}
	if err != nil {
		return s, err
	}
	if s.status == "collection_failed" || s.manifestID == nil {
		return s, fmt.Errorf("%w: %d", ErrCollectionFailed, id)
	}
	return s, nil
}
