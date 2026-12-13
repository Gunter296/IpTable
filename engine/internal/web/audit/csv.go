package audit

import (
	"encoding/csv"
	"io"
	"strings"
	"time"
)

// CSVHeader là hàng tiêu đề của file xuất.
var CSVHeader = []string{"at", "actor", "role", "action", "object", "result", "ip"}

// SafeCell vô hiệu hoá công thức bảng tính (CSV injection): ô bắt đầu bằng = + - @ tab hoặc CR được thêm dấu nháy đơn đứng đầu.
func SafeCell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

// CSVWriter ghi các dòng audit dạng CSV (UTF-8).
type CSVWriter struct {
	w   *csv.Writer
	loc *time.Location
}

// NewCSVWriter ghi tiêu đề và trả writer; loc là múi giờ hiển thị cột at.
func NewCSVWriter(out io.Writer, loc *time.Location) (*CSVWriter, error) {
	c := &CSVWriter{w: csv.NewWriter(out), loc: loc}
	return c, c.w.Write(CSVHeader)
}

// Write ghi một dòng (đã vô hiệu hoá công thức ở mọi ô chữ).
func (c *CSVWriter) Write(r Row) error {
	return c.w.Write([]string{r.At.In(c.loc).Format("02/01/2006 15:04:05"), SafeCell(r.Actor), SafeCell(r.Role), SafeCell(r.Action),
		SafeCell(r.Object), SafeCell(r.Result), SafeCell(r.IP)})
}

// Flush đẩy bộ đệm và trả lỗi ghi nếu có.
func (c *CSVWriter) Flush() error {
	c.w.Flush()
	return c.w.Error()
}
