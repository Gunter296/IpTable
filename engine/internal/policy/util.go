package policy

import (
	"strconv"

	"itablev2/engine/internal/canon"
)

// itoa đổi số nguyên sang chuỗi.
func itoa(n int) string { return strconv.Itoa(n) }

// strp trả con trỏ tới bản sao của chuỗi.
func strp(s string) *string { return &s }

// canonKey dựng finding_key theo D-015 (băm server, mã policy, subject_key).
func canonKey(server, code, subjectKey string) string {
	return canon.FindingKey(server, code, subjectKey)
}
