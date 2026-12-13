package server

import (
	"net/http"
	"strconv"
)

// MaxPageSize là trần page_size.
const MaxPageSize = 200

// Page là tham số phân trang đã kẹp.
type Page struct {
	Page int
	Size int
}

// Offset trả vị trí bắt đầu của trang.
func (p Page) Offset() int { return (p.Page - 1) * p.Size }

// ParsePage đọc page, page_size từ query; page<1 → 1, size kẹp 1…200, sai → mặc định def.
func ParsePage(r *http.Request, def int) Page {
	p := Page{Page: 1, Size: def}
	if n, err := strconv.Atoi(r.URL.Query().Get("page")); err == nil && n >= 1 {
		p.Page = n
	}
	if n, err := strconv.Atoi(r.URL.Query().Get("page_size")); err == nil {
		if n < 1 {
			n = def
		}
		if n > MaxPageSize {
			n = MaxPageSize
		}
		p.Size = n
	}
	return p
}

// Paged là phản hồi phân trang chuẩn.
type Paged[T any] struct {
	Items    []T `json:"items"`
	Total    int `json:"total"`
	Page     int `json:"page"`
	PageSize int `json:"page_size"`
}

// NewPaged dựng phản hồi phân trang; items nil được đổi thành mảng rỗng.
func NewPaged[T any](items []T, total int, p Page) Paged[T] {
	if items == nil {
		items = []T{}
	}
	return Paged[T]{Items: items, Total: total, Page: p.Page, PageSize: p.Size}
}
