package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"
)

// RequestIDHeader là header mang mã tra cứu của request (D-281): trả về cho trình duyệt và ghi trong log/nhật ký lỗi.
const RequestIDHeader = "X-Request-ID"

// Log là logger JSON của itable-web (stderr); test có thể thay.
var Log = slog.New(slog.NewJSONHandler(os.Stderr, nil)).With("component", "itable-web")

// WebError là một lỗi 500 của web, chuyển cho Deps.ErrorLog để ghi bảng error_log.
type WebError struct {
	RequestID string
	Method    string
	Path      string
	Pattern   string
	User      string
	Err       error
}

// reqInfo là thông tin dùng chung giữa middleware ngoài cùng và handler: mã request, người dùng, lỗi nội bộ.
type reqInfo struct {
	ID   string
	User string
	Err  error
}

type ctxReqKey struct{}

// reqInfoFrom lấy reqInfo của request (nil nếu request không đi qua withRequestLog, vd test gọi thẳng handler).
func reqInfoFrom(ctx context.Context) *reqInfo {
	ri, _ := ctx.Value(ctxReqKey{}).(*reqInfo)
	return ri
}

// RequestID trả mã tra cứu của request ("" nếu không có).
func RequestID(ctx context.Context) string {
	if ri := reqInfoFrom(ctx); ri != nil {
		return ri.ID
	}
	return ""
}

// newRequestID sinh mã 16 ký tự hex.
func newRequestID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// logWriter ghi nhớ mã trạng thái và lỗi nội bộ mà handler báo qua RecordError.
type logWriter struct {
	http.ResponseWriter
	status int
	info   *reqInfo
}

// WriteHeader ghi nhớ mã rồi chuyển tiếp.
func (w *logWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

// Write ngầm định 200 nếu handler chưa gọi WriteHeader.
func (w *logWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

// Flush chuyển tiếp nếu writer bên dưới hỗ trợ.
func (w *logWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// recordError lưu lỗi nội bộ của request để log và ghi nhật ký lỗi.
func (w *logWriter) recordError(err error) { w.info.Err = err }

// RecordError gắn lỗi nội bộ vào request đang xử lý (dò qua các writer bọc ngoài bằng Unwrap); false nếu không tìm thấy.
func RecordError(w http.ResponseWriter, err error) bool {
	for w != nil {
		if lw, ok := w.(*logWriter); ok {
			lw.recordError(err)
			return true
		}
		u, ok := w.(interface{ Unwrap() http.ResponseWriter })
		if !ok {
			return false
		}
		w = u.Unwrap()
	}
	return false
}

// withRequestLog gán X-Request-ID, đo thời gian, ghi một dòng log JSON cho mỗi request API (và mọi request lỗi);
// lỗi nội bộ được chuyển cho Deps.ErrorLog để lưu bảng error_log (D-281).
func (s *Server) withRequestLog(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		info := &reqInfo{ID: newRequestID()}
		w.Header().Set(RequestIDHeader, info.ID)
		r2 := r.WithContext(context.WithValue(r.Context(), ctxReqKey{}, info))
		lw := &logWriter{ResponseWriter: w, info: info}
		start := time.Now()
		next.ServeHTTP(lw, r2)
		s.logRequest(r2, lw.status, time.Since(start), info)
	})
}

// logRequest ghi dòng log của request: 5xx/lỗi nội bộ = error, 4xx = warn, còn lại info (chỉ /api/ để không ồn).
func (s *Server) logRequest(r *http.Request, status int, d time.Duration, info *reqInfo) {
	if status == 0 {
		status = http.StatusOK
	}
	api := strings.Contains(r.URL.Path, "/api/")
	if !api && status < 400 {
		return
	}
	attrs := []any{"request_id", info.ID, "method", r.Method, "path", r.URL.Path, "pattern", r.Pattern, "status", status,
		"duration_ms", d.Milliseconds(), "user", info.User}
	switch {
	case clientGone(r, info.Err):
		// Trình duyệt tự huỷ request (đổi trang, đóng tab): không phải lỗi hệ thống, không ghi error_log.
		Log.Warn("client closed request", append(attrs, "error", info.Err.Error())...)
	case info.Err != nil || status >= 500:
		if info.Err != nil {
			attrs = append(attrs, "error", info.Err.Error())
		}
		Log.Error("request failed", attrs...)
		if info.Err != nil && s.Deps.ErrorLog != nil {
			s.Deps.ErrorLog(WebError{RequestID: info.ID, Method: r.Method, Path: r.URL.Path, Pattern: r.Pattern,
				User: info.User, Err: info.Err})
		}
	case status >= 400:
		Log.Warn("request", attrs...)
	default:
		Log.Info("request", attrs...)
	}
}

// clientGone cho biết lỗi chỉ là do client đã ngắt (context của request bị huỷ), không phải lỗi phía server.
func clientGone(r *http.Request, err error) bool {
	return err != nil && errors.Is(err, context.Canceled) && r.Context().Err() != nil
}
