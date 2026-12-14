-- Phân trang 15 dòng/trang: ORDER BY ... LIMIT/OFFSET của /api/ops/events cần index khớp thứ tự sắp xếp
-- (index ops_event_kind_idx cũ bắt đầu bằng kind nên không dùng được). Chỉ thêm index, không đổi dữ liệu.
CREATE INDEX IF NOT EXISTS ops_event_created_idx ON ops_event (created_at DESC, event_id DESC);
