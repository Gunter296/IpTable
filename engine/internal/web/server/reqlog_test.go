package server_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"itablev2/engine/internal/web/server"
)

// newLogServer dựng Server không cần DB, ghi lại các WebError chuyển cho Deps.ErrorLog.
func newLogServer(t *testing.T, h http.HandlerFunc) (*server.Server, *[]server.WebError) {
	t.Helper()
	var got []server.WebError
	s := server.New(server.Config{}, server.Deps{ErrorLog: func(e server.WebError) { got = append(got, e) }})
	s.Handle("GET /api/boom", server.Route{Public: true}, h)
	return s, &got
}

// Lỗi 500 thật: có mã tra cứu trong header và thân, và được chuyển sang nhật ký lỗi.
func TestInternalErrorRecorded(t *testing.T) {
	s, got := newLogServer(t, func(w http.ResponseWriter, r *http.Request) {
		server.InternalError(w, fmt.Errorf("đọc bảng: %w", errors.New("db down")))
	})
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest("GET", "/api/boom", nil))
	if rec.Code != 500 || rec.Header().Get(server.RequestIDHeader) == "" {
		t.Fatalf("code=%d header=%q", rec.Code, rec.Header().Get(server.RequestIDHeader))
	}
	if len(*got) != 1 || (*got)[0].Pattern != "GET /api/boom" || (*got)[0].Err.Error() != "đọc bảng: db down" {
		t.Fatalf("error log = %+v", *got)
	}
}

// Client tự huỷ request (context canceled): không ghi nhật ký lỗi.
func TestClientCancelNotRecorded(t *testing.T) {
	s, got := newLogServer(t, func(w http.ResponseWriter, r *http.Request) {
		server.InternalError(w, fmt.Errorf("truy vấn: %w", r.Context().Err()))
	})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, httptest.NewRequest("GET", "/api/boom", nil).WithContext(ctx))
	if len(*got) != 0 {
		t.Fatalf("không được ghi lỗi khi client huỷ: %+v", *got)
	}
}
