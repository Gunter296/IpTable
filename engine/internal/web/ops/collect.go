package ops

import (
	"net/http"
	"net/netip"
	"strings"

	"itablev2/engine/internal/web/server"
)

// maxCollectIPs là số IP tối đa một lần sinh script.
const maxCollectIPs = 500

// collectScript xử lý POST /api/collect-script {ips[]}: chỉ sinh văn bản script (D-201), không chạy, không SSH.
func (h *Handler) collectScript(w http.ResponseWriter, r *http.Request) {
	var b struct {
		IPs []string `json:"ips"`
	}
	if !server.DecodeJSON(w, r, &b) {
		return
	}
	ips, bad := parseIPs(b.IPs)
	if len(ips) == 0 || bad != "" || len(b.IPs) > maxCollectIPs {
		msg := "Vui lòng nhập ít nhất một địa chỉ IP hợp lệ."
		if bad != "" {
			msg = "Địa chỉ IP không hợp lệ: " + safeEcho(bad)
		}
		server.WriteError(w, 400, "validation_error", msg, server.WithField("ips"))
		return
	}
	server.AuditFrom(r.Context()).Object = itoa(len(ips)) + " ips"
	server.WriteJSON(w, 200, map[string]string{"script": buildScript(ips)})
}

// parseIPs chuẩn hoá danh sách IP (loại trùng, giữ thứ tự); trả IP đầu tiên sai nếu có.
func parseIPs(in []string) ([]string, string) {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		a, err := netip.ParseAddr(strings.TrimSpace(s))
		if err != nil || a.Zone() != "" {
			return nil, s
		}
		c := a.Unmap().String()
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	return out, ""
}

// safeEcho rút gọn chuỗi người dùng nhập để đưa vào thông báo lỗi (không echo ký tự điều khiển).
func safeEcho(s string) string {
	rs := []rune(s)
	if len(rs) > 40 {
		rs = rs[:40]
	}
	for i, c := range rs {
		if c < 0x20 || c == 0x7f {
			rs[i] = '?'
		}
	}
	return string(rs)
}

// itoa đổi số nguyên sang chuỗi.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for ; n > 0; n /= 10 {
		b = append([]byte{byte('0' + n%10)}, b...)
	}
	return string(b)
}

// buildScript dựng script bash thu thập; mọi IP đã được chuẩn hoá (chỉ gồm 0-9a-f.:) nên an toàn khi nhúng trong dấu nháy.
func buildScript(ips []string) string {
	var sb strings.Builder
	sb.WriteString(scriptHead)
	for _, ip := range ips {
		sb.WriteString("  '" + ip + "'\n")
	}
	sb.WriteString(scriptTail)
	return sb.String()
}
