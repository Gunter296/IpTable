// Package ops phục vụ Nạp dữ liệu và Vận hành (Task 10): upload nhiều file, danh sách file, requeue, đóng cưỡng bức,
// sinh script thu thập, sự kiện vận hành, trạng thái và công tắc dọn dẹp.
package ops

import (
	"net/http"
	"strconv"
	"strings"
	"time"

	"itablev2/engine/internal/web/server"
	"itablev2/engine/internal/web/webcore"
)

// Handler là nhóm API Nạp dữ liệu/Vận hành.
type Handler struct {
	Core *webcore.Store
	Cfg  server.Config
	Now  func() time.Time
}

// uploadOverhead là phần dư của giới hạn thân request cho biên multipart.
const uploadOverhead = 1 << 20

// Register đăng ký các endpoint (từ operator trở lên).
func Register(s *server.Server, core *webcore.Store, now func() time.Time) {
	h := &Handler{Core: core, Cfg: s.Cfg, Now: now}
	op := func(action string) server.Route { return server.Route{MinRole: server.RoleOperator, Action: action} }
	up := op("upload_snapshots")
	up.MaxBody = s.Cfg.MaxUploadBytes + uploadOverhead
	s.Handle("POST /api/uploads", up, h.upload)
	s.Handle("GET /api/batches/{id}/files", op(""), h.files)
	s.Handle("POST /api/batches/{id}/requeue", op("requeue_files"), h.requeue)
	s.Handle("POST /api/batches/{id}/force-close", op("force_close_batch"), h.forceClose)
	s.Handle("POST /api/collect-script", op("generate_collect_script"), h.collectScript)
	s.Handle("GET /api/ops/events", op(""), h.events)
	s.Handle("POST /api/ops/events/{id}/ack", op("ack_event"), h.ack)
	s.Handle("GET /api/ops/status", op(""), h.status)
	s.Handle("POST /api/ops/cleanup-toggle", op("toggle_cleanup"), h.cleanupToggle)
}

// idNum đọc số sau tiền tố ("BF-12" → 12); ok=false nếu sai dạng.
func idNum(s, prefix string) (int64, bool) {
	rest, found := strings.CutPrefix(s, prefix)
	if !found {
		return 0, false
	}
	n, err := strconv.ParseInt(rest, 10, 64)
	return n, err == nil && n > 0
}

// actor trả tên người thao tác của request.
func actor(r *http.Request) string {
	if p := server.CurrentUser(r.Context()); p != nil {
		return p.Username
	}
	return ""
}
