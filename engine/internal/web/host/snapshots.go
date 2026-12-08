package host

import (
	"context"
	"fmt"
	"strings"
	"time"

	"itablev2/engine/internal/web/server"
	"itablev2/engine/internal/web/webcore"
)

// SnapInfo là một snapshot của host với mã hiển thị S-YYYYMMDD-NN.
type SnapInfo struct {
	ID          string
	SnapshotID  int64
	ManifestID  int64
	CollectedAt time.Time
	Batch       string
	Status      string
	Quality     string
}

// Snapshots liệt kê snapshot của server, mới nhất trước; mã NN = thứ tự trong ngày (múi Saigon).
func Snapshots(ctx context.Context, c *webcore.Store, serverID int64) ([]SnapInfo, error) {
	rows, err := c.Pool.Query(ctx, `SELECT snapshot_id, coalesce(manifest_id,0), collected_at, coalesce(batch_id,''), status,
		coalesce(capture_quality,'') FROM snapshot WHERE server_id=$1 ORDER BY collected_at, snapshot_id`, serverID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	perDay := map[string]int{}
	var out []SnapInfo
	for rows.Next() {
		var s SnapInfo
		if err := rows.Scan(&s.SnapshotID, &s.ManifestID, &s.CollectedAt, &s.Batch, &s.Status, &s.Quality); err != nil {
			return nil, err
		}
		day := s.CollectedAt.In(server.Saigon()).Format("20060102")
		perDay[day]++
		s.ID = fmt.Sprintf("S-%s-%02d", day, perDay[day])
		out = append(out, s)
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, rows.Err()
}

// find tìm snapshot theo mã hiển thị.
func find(list []SnapInfo, id string) (SnapInfo, bool) {
	for _, s := range list {
		if strings.EqualFold(s.ID, id) {
			return s, true
		}
	}
	return SnapInfo{}, false
}

// forBatch trả snapshot của host ứng với đợt: snapshot gắn đợt, nếu vắng thì snapshot gần nhất ≤ thời điểm hoàn tất đợt.
func forBatch(list []SnapInfo, b webcore.Batch) (SnapInfo, bool) {
	var best SnapInfo
	found := false
	for _, s := range list { // mới nhất trước
		if s.Batch == b.ID {
			return s, true
		}
		if !found && !s.CollectedAt.After(b.Completed) {
			best, found = s, true
		}
	}
	return best, found
}
