package server

import (
	"context"
	"errors"
)

// Role là vai trò người dùng; viewer < operator < admin.
type Role int

// Các vai trò.
const (
	RoleNone Role = iota
	RoleViewer
	RoleOperator
	RoleAdmin
)

// String trả tên vai trò.
func (r Role) String() string {
	switch r {
	case RoleViewer:
		return "viewer"
	case RoleOperator:
		return "operator"
	case RoleAdmin:
		return "admin"
	}
	return ""
}

// ParseRole đổi chuỗi sang Role (RoleNone nếu lạ).
func ParseRole(s string) Role {
	switch s {
	case "viewer":
		return RoleViewer
	case "operator":
		return RoleOperator
	case "admin":
		return RoleAdmin
	}
	return RoleNone
}

// Principal là người dùng đã xác thực của một request.
type Principal struct {
	ID         int64
	Username   string
	FullName   string
	Role       Role
	MustChange bool
	SessionID  string
	CSRF       string
}

// ErrNoSession báo token không có phiên hợp lệ.
var ErrNoSession = errors.New("không có phiên hợp lệ")

// SessionResolver tra phiên theo token cookie và gia hạn trượt.
type SessionResolver interface {
	Resolve(ctx context.Context, token, ip string) (*Principal, error)
}

type ctxKey int

const (
	keyPrincipal ctxKey = iota
	keyAudit
)

// CurrentUser trả người dùng của request (nil nếu chưa đăng nhập).
func CurrentUser(ctx context.Context) *Principal {
	p, _ := ctx.Value(keyPrincipal).(*Principal)
	return p
}

// AuditInfo cho handler ghi đè nội dung dòng audit sẽ được middleware ghi.
type AuditInfo struct {
	Actor, Role, Object, Result string
	Detail                      map[string]any
	Skip                        bool
}

// AuditFrom trả AuditInfo của request để handler chỉnh object/result/actor.
func AuditFrom(ctx context.Context) *AuditInfo {
	a, _ := ctx.Value(keyAudit).(*AuditInfo)
	if a == nil {
		return &AuditInfo{}
	}
	return a
}
