package ops

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"itablev2/engine/internal/web/server"
	"itablev2/engine/internal/web/webcore"
)

// levelOf đổi severity của DB sang mức hiển thị (error→High, warning→Medium, info→Low).
func levelOf(sev string) string {
	switch sev {
	case "error":
		return "High"
	case "warning":
		return "Medium"
	}
	return "Low"
}

// eventTexts là mẫu thông điệp theo loại sự kiện (kind) của Ingestion/Loader/Engine.
var eventTexts = map[string]string{
	"batch_completed":              "Đợt đã hoàn tất",
	"batch_force_closed":           "Đợt bị đóng cưỡng bức",
	"servers_absent":               "Có server vắng mặt so với đợt trước",
	"engine_failed":                "Engine lỗi khi đánh giá một server",
	"evaluation_incomplete":        "Đánh giá chưa đầy đủ",
	"eval_retry_exhausted":         "Đánh giá hết lượt thử lại",
	"file_failed":                  "File snapshot nạp lỗi",
	"file_rejected_stale":          "File bị từ chối vì cũ hơn snapshot hiện có",
	"collection_failed":            "Thu thập thất bại ở phía server",
	"duplicate_server_in_batch":    "Trùng server trong cùng một đợt",
	"disk_full":                    "Đĩa đầy",
	"inbox_disk_high":              "Dung lượng thư mục nhận cao",
	"stale_claim_reset":            "Việc bị bỏ rơi được trả lại hàng đợi",
	"maintenance_done":             "Dọn dẹp dữ liệu đã chạy xong",
	"maintenance_schedule_paused":  "Lịch dọn dẹp hằng ngày đã tắt",
	"maintenance_schedule_resumed": "Lịch dọn dẹp hằng ngày đã bật",
	"asset_service_stale":          "Bảng tài sản/dịch vụ đã cũ",
	"server_purged":                "Server đã bị xoá sau thời hạn lưu",
	"server_reactivated":           "Server hoạt động trở lại",
	"worker_crashed":               "Worker thoát bất thường",
	"eval_failed":                  "Đánh giá lỗi ngoài Engine (bug hoặc dữ liệu)",
	"batch_close_failed":           "Chốt đợt lỗi, đợt sẽ thử chốt lại",
	"batch_scan_failed":            "Quét header của đợt lỗi, đợt sẽ thử quét lại",
	"worker_memory_exceeded":       "Worker vượt giới hạn RAM",
}

// messageKeys là các khoá payload được ghép vào thông điệp, kèm nhãn tiếng Việt (bước lỗi xem ở chi tiết, không ghép).
var messageKeys = []struct{ key, label string }{
	{"server", "server"}, {"file_name", "file"}, {"by", "bởi"}, {"count", "số lượng"},
	{"files_failed", "file lỗi"}, {"evals_failed", "lần đánh giá lỗi"}, {"reason", "lý do"},
}

// eventMessage dựng thông điệp hiển thị từ kind, đợt và payload.
func eventMessage(kind string, batch *string, payload []byte) string {
	var p map[string]any
	_ = json.Unmarshal(payload, &p)
	if m, ok := p["message"].(string); ok && m != "" {
		return m
	}
	msg, ok := eventTexts[kind]
	if !ok {
		msg = kind
	}
	if batch != nil && *batch != "" {
		msg += " (đợt " + *batch + ")"
	}
	if len(p) > 0 {
		var parts []string
		for _, k := range messageKeys {
			if v, found := p[k.key]; found {
				parts = append(parts, fmt.Sprintf("%s %v", k.label, v))
			}
		}
		if len(parts) > 0 {
			msg += ": " + strings.Join(parts, ", ")
		}
	}
	return msg
}

// eventObj là sự kiện vận hành trả cho frontend.
type eventObj struct {
	ID      string          `json:"id"`
	Level   string          `json:"level"`
	Message string          `json:"message"`
	At      string          `json:"at"`
	AckBy   *string         `json:"ack_by"`
	AckAt   *string         `json:"ack_at"`
	Kind    string          `json:"kind"`
	Batch   *string         `json:"batch_id"`
	Host    *string         `json:"host"`
	Detail  json.RawMessage `json:"detail"` // payload gốc của ops_event (exit_code, error...) để xem chi tiết lỗi
}

const eventSelect = `SELECT e.event_id, e.severity, e.kind, e.batch_id, coalesce(e.payload,'{}'::jsonb), e.created_at, e.acknowledged_by, e.acknowledged_at,
	coalesce(s.dcim_name, host(s.ip)) FROM ops_event e LEFT JOIN server s ON s.server_id = e.server_id`

// scanEvent đọc một dòng ops_event thành eventObj.
func scanEvent(row interface{ Scan(...any) error }) (eventObj, error) {
	var e eventObj
	var id int64
	var sev, kind string
	var batch *string
	var payload []byte
	var at, ackAt *time.Time
	if err := row.Scan(&id, &sev, &kind, &batch, &payload, &at, &e.AckBy, &ackAt, &e.Host); err != nil {
		return e, err
	}
	e.ID, e.Level, e.Message, e.At = fmt.Sprintf("EV-%d", id), levelOf(sev), eventMessage(kind, batch, payload), server.DisplayTime(*at)
	e.AckAt = server.DisplayTimePtr(ackAt)
	e.Kind, e.Batch, e.Detail = kind, batch, json.RawMessage(payload)
	return e, nil
}

// events xử lý GET /api/ops/events?page.
func (h *Handler) events(w http.ResponseWriter, r *http.Request) {
	pg := server.ParsePage(r, 20)
	var total int
	if err := h.Core.Pool.QueryRow(r.Context(), `SELECT count(*) FROM ops_event`).Scan(&total); err != nil {
		webcore.Internal(w, err)
		return
	}
	rows, err := h.Core.Pool.Query(r.Context(), eventSelect+` ORDER BY e.created_at DESC, e.event_id DESC LIMIT $1 OFFSET $2`, pg.Size, pg.Offset())
	if err != nil {
		webcore.Internal(w, err)
		return
	}
	defer rows.Close()
	items := []eventObj{}
	for rows.Next() {
		e, err := scanEvent(rows)
		if err != nil {
			webcore.Internal(w, err)
			return
		}
		items = append(items, e)
	}
	server.WriteJSON(w, 200, server.NewPaged(items, total, pg))
}

// ack xử lý POST /api/ops/events/{id}/ack: chỉ người đầu tiên được ghi (D-197); chỉ sự kiện error/warning.
func (h *Handler) ack(w http.ResponseWriter, r *http.Request) {
	id, ok := idNum(r.PathValue("id"), "EV-")
	if !ok {
		server.WriteError(w, 404, "not_found", "Không tìm thấy sự kiện.")
		return
	}
	server.AuditFrom(r.Context()).Object = r.PathValue("id")
	var sev string
	if err := h.Core.Pool.QueryRow(r.Context(), `SELECT severity FROM ops_event WHERE event_id=$1`, id).Scan(&sev); err != nil {
		server.WriteError(w, 404, "not_found", "Không tìm thấy sự kiện.")
		return
	}
	if sev == "info" {
		server.WriteError(w, 409, "not_ackable", "Chỉ sự kiện mức cao hoặc trung bình mới cần xác nhận.")
		return
	}
	_, err := h.Core.Pool.Exec(r.Context(), `UPDATE ops_event SET acknowledged_by=$2, acknowledged_at=$3 WHERE event_id=$1 AND acknowledged_at IS NULL`,
		id, actor(r), h.Now())
	if err != nil {
		webcore.Internal(w, err)
		return
	}
	e, err := scanEvent(h.Core.Pool.QueryRow(r.Context(), eventSelect+` WHERE e.event_id=$1`, id))
	if err != nil {
		webcore.Internal(w, err)
		return
	}
	server.WriteJSON(w, 200, map[string]any{"ok": true, "event": e})
}
