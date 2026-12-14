package assets

import (
	"errors"
	"io"
	"net/http"
	"path/filepath"
	"time"

	"itablev2/engine/internal/web/server"
	"itablev2/engine/internal/web/webcore"
)

// maxFileBytes là dung lượng tối đa file danh bạ (16 MiB).
const maxFileBytes = 16 << 20

// Handler là nhóm API danh bạ tài sản.
type Handler struct {
	Store *Store
}

// Register đăng ký GET (mọi vai trò) và POST nạp file (admin).
func Register(s *server.Server, now func() time.Time) {
	h := &Handler{Store: &Store{Pool: s.Deps.Pool, Now: now}}
	s.Handle("GET /api/assets", server.Route{MinRole: server.RoleViewer}, h.get)
	s.Handle("POST /api/assets", server.Route{MinRole: server.RoleAdmin, Action: "load_assets", MaxBody: maxFileBytes + 1<<20}, h.load)
}

// get xử lý GET /api/assets.
func (h *Handler) get(w http.ResponseWriter, r *http.Request) {
	sum, err := h.Store.List(r.Context())
	if err != nil {
		webcore.Internal(w, err)
		return
	}
	server.WriteJSON(w, 200, sum)
}

// load xử lý POST /api/assets (multipart, trường `file` là JSON instance_services) và ghi đè danh bạ.
func (h *Handler) load(w http.ResponseWriter, r *http.Request) {
	f, hdr, err := r.FormFile("file")
	if err != nil {
		server.WriteError(w, 400, "validation_error", "Thiếu file JSON danh bạ (trường `file`).", server.WithField("file"))
		return
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil || len(data) > maxFileBytes {
		server.WriteError(w, 413, "too_large", "File danh bạ quá lớn (tối đa 16 MiB).")
		return
	}
	rows, err := Parse(data)
	if errors.Is(err, ErrBadFile) {
		server.WriteError(w, 400, "validation_error", "File không có IP hợp lệ nào. Chấp nhận dict {ip: bản ghi} hoặc list bản ghi có trường `ip` hoặc `instance_ip`.", server.WithField("file"))
		return
	}
	name := filepath.Base(hdr.Filename)
	if err = h.Store.Replace(r.Context(), rows, name); err != nil {
		webcore.Internal(w, err)
		return
	}
	server.AuditFrom(r.Context()).Object = name
	server.WriteJSON(w, 200, map[string]any{"loaded": len(rows), "source": name})
}
