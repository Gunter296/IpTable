package policy

import "strconv"

// itoa đổi số nguyên sang chuỗi.
func itoa(n int) string { return strconv.Itoa(n) }

// strp trả con trỏ tới bản sao của chuỗi.
func strp(s string) *string { return &s }
