package server

import "time"

// saigon là múi giờ hiển thị (UTC+7, không DST).
var saigon = time.FixedZone("Asia/Saigon", 7*3600)

// DisplayTime định dạng DD/MM/YYYY HH:MM theo múi Asia/Saigon.
func DisplayTime(t time.Time) string { return t.In(saigon).Format("02/01/2006 15:04") }

// DisplayShort định dạng DD/MM HH:MM (snapshot_at).
func DisplayShort(t time.Time) string { return t.In(saigon).Format("02/01 15:04") }

// DisplayTimePtr định dạng con trỏ thời gian, nil → nil.
func DisplayTimePtr(t *time.Time) *string {
	if t == nil {
		return nil
	}
	s := DisplayTime(*t)
	return &s
}

// Saigon trả múi giờ hiển thị.
func Saigon() *time.Location { return saigon }
