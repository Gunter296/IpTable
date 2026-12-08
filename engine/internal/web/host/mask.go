// Package host phục vụ Danh sách host, chi tiết host, 9 tab, Hiện secret và So sánh snapshot (Task 5).
package host

// Mask che giá trị nhạy cảm: giữ 8 ký tự (rune) đầu rồi thêm "…" (viewer nhận dạng này, D-096).
func Mask(s string) string {
	r := []rune(s)
	if len(r) <= 8 {
		return string(r) + "…"
	}
	return string(r[:8]) + "…"
}
