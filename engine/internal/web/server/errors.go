// Package server chứa khung HTTP của itable-web: router, middleware, lỗi JSON, phân trang, thời gian.
package server

import (
	"encoding/json"
	"errors"
	"net/http"
)

// errBody là thân lỗi chuẩn {"error":{...}}.
type errBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Field   string `json:"field,omitempty"`
	Pos     *int   `json:"pos,omitempty"`
	// RequestID là mã tra cứu của lỗi 5xx (D-281): khớp dòng log và nhật ký lỗi của request.
	RequestID string `json:"request_id,omitempty"`
}

// ErrOpt tuỳ chỉnh thân lỗi.
type ErrOpt func(*errBody)

// WithField gắn tên trường gây lỗi.
func WithField(f string) ErrOpt { return func(e *errBody) { e.Field = f } }

// WithPos gắn vị trí ký tự gây lỗi (truy vấn cú pháp).
func WithPos(p int) ErrOpt { return func(e *errBody) { e.Pos = &p } }

// WriteJSON ghi v dạng JSON với mã trạng thái status.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// WriteError ghi lỗi chuẩn {"error":{"code","message","field?","pos?"}}.
func WriteError(w http.ResponseWriter, status int, code, msg string, opts ...ErrOpt) {
	e := errBody{Code: code, Message: msg}
	for _, o := range opts {
		o(&e)
	}
	if id := w.Header().Get(RequestIDHeader); status >= 500 && id != "" {
		e.RequestID = id
		e.Message += " Mã tra cứu: " + id + "."
	}
	WriteJSON(w, status, map[string]any{"error": e})
}

// DecodeJSON giải mã thân JSON (đã bị giới hạn kích thước ở middleware); lỗi → 400 validation_error.
func DecodeJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(v); err != nil {
		WriteError(w, http.StatusBadRequest, "validation_error", "Dữ liệu gửi lên không hợp lệ.")
		return false
	}
	return true
}

// InternalError ghi lỗi 500 kèm mã tra cứu; lỗi gốc đi vào log JSON và nhật ký lỗi của request (D-281),
// người dùng chỉ thấy thông điệp chung.
func InternalError(w http.ResponseWriter, err error) {
	if err == nil {
		err = errors.New("lỗi không rõ")
	}
	if !RecordError(w, err) {
		Log.Error("lỗi nội bộ", "error", err.Error())
	}
	WriteError(w, http.StatusInternalServerError, "internal", "Lỗi hệ thống.")
}
