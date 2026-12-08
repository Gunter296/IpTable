package auth

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	"itablev2/engine/internal/web/server"
)

// Lỗi nghiệp vụ đăng nhập.
var (
	ErrBadCredentials = errors.New("sai tên đăng nhập hoặc mật khẩu")
	ErrLocked         = errors.New("tài khoản tạm khoá")
	ErrTempExpired    = errors.New("mật khẩu tạm đã hết hạn")
	ErrWeakPassword   = errors.New("mật khẩu quá yếu")
)

// Service chứa nghiệp vụ xác thực; Now cho phép đồng hồ giả trong test.
type Service struct {
	Store *Store
	Cfg   server.Config
	Now   func() time.Time
}

// UserDTO là đối tượng user trả cho frontend.
type UserDTO struct {
	ID            string  `json:"id"`
	Username      string  `json:"username"`
	FullName      string  `json:"full_name"`
	Role          string  `json:"role"`
	LastLogin     *string `json:"last_login"`
	Status        string  `json:"status"`
	MustChange    bool    `json:"must_change"`
	LockedMinutes int     `json:"locked_minutes"`
	Disabled      bool    `json:"disabled"`
}

// ToDTO dựng UserDTO; status: disabled > temp_locked > must_change > active.
func ToDTO(u *UserRow, now time.Time) UserDTO {
	d := UserDTO{ID: "u" + strconv.FormatInt(u.ID, 10), Username: u.Username, FullName: u.FullName, Role: u.Role,
		LastLogin: server.DisplayTimePtr(u.LastLogin), Status: "active", MustChange: u.MustChange, Disabled: u.Disabled}
	switch {
	case u.Disabled:
		d.Status = "disabled"
	case u.LockedUntil != nil && u.LockedUntil.After(now):
		d.Status = "temp_locked"
		d.LockedMinutes = int((u.LockedUntil.Sub(now) + time.Minute - 1) / time.Minute)
	case u.MustChange:
		d.Status = "must_change"
	}
	return d
}

// ParseUserID đổi "u<n>" thành id số.
func ParseUserID(s string) (int64, bool) {
	if !strings.HasPrefix(s, "u") {
		return 0, false
	}
	n, err := strconv.ParseInt(s[1:], 10, 64)
	return n, err == nil && n > 0
}

// Login kiểm tra mật khẩu, khoá/mở khoá và tạo phiên; trả token và user.
func (s *Service) Login(ctx context.Context, username, pw, ip string) (string, *UserRow, error) {
	now := s.Now()
	u, err := s.Store.ByUsername(ctx, username)
	if errors.Is(err, ErrNotFound) {
		VerifyPassword(pw, dummyHash)
		return "", nil, ErrBadCredentials
	}
	if err != nil {
		return "", nil, err
	}
	if u.LockedUntil != nil && u.LockedUntil.After(now) {
		return "", u, ErrLocked
	}
	if u.Disabled || !VerifyPassword(pw, u.PasswordHash) {
		return s.failLogin(ctx, u, now)
	}
	if u.MustChange && u.TempExpires != nil && u.TempExpires.Before(now) {
		return "", u, ErrTempExpired
	}
	return s.openSession(ctx, u, ip, now)
}

// failLogin tăng bộ đếm sai (và khoá khi đủ ngưỡng) rồi trả lỗi chung.
func (s *Service) failLogin(ctx context.Context, u *UserRow, now time.Time) (string, *UserRow, error) {
	if !u.Disabled {
		lock := now.Add(time.Duration(s.Cfg.LockMinutes) * time.Minute)
		if _, err := s.Store.RecordFailure(ctx, u.ID, s.Cfg.LockThreshold, lock); err != nil {
			return "", u, err
		}
	}
	return "", u, ErrBadCredentials
}

// openSession đặt lại bộ đếm, tạo token phiên mới (chống session fixation) và lưu hash.
func (s *Service) openSession(ctx context.Context, u *UserRow, ip string, now time.Time) (string, *UserRow, error) {
	tok, err := NewToken()
	if err != nil {
		return "", u, err
	}
	if err := s.Store.RecordSuccess(ctx, u.ID, now); err != nil {
		return "", u, err
	}
	exp := now.Add(time.Duration(s.Cfg.SessionHours) * time.Hour)
	if err := s.Store.CreateSession(ctx, tok, u.ID, now, exp, ip); err != nil {
		return "", u, err
	}
	t := now
	u.LastLogin = &t
	return tok, u, nil
}

// Resolve tra phiên theo token, gia hạn trượt; implements server.SessionResolver.
func (s *Service) Resolve(ctx context.Context, token, ip string) (*server.Principal, error) {
	now := s.Now()
	u, err := s.Store.Touch(ctx, token, now, now.Add(time.Duration(s.Cfg.SessionHours)*time.Hour))
	if errors.Is(err, ErrNotFound) {
		return nil, server.ErrNoSession
	}
	if err != nil {
		return nil, err
	}
	return &server.Principal{ID: u.ID, Username: u.Username, FullName: u.FullName, Role: server.ParseRole(u.Role),
		MustChange: u.MustChange, SessionID: token}, nil
}

// ChangePassword đổi mật khẩu của chính user; thu hồi phiên khác của user đó.
func (s *Service) ChangePassword(ctx context.Context, p *server.Principal, oldPw, newPw string) error {
	u, err := s.Store.ByID(ctx, p.ID)
	if err != nil {
		return err
	}
	if !VerifyPassword(oldPw, u.PasswordHash) {
		return ErrBadCredentials
	}
	if len([]rune(newPw)) < MinPasswordLen || newPw == oldPw {
		return ErrWeakPassword
	}
	h, err := HashPassword(newPw)
	if err != nil {
		return err
	}
	if err := s.Store.SetPassword(ctx, u.ID, h, false, nil); err != nil {
		return err
	}
	return s.Store.DeleteUserSessions(ctx, u.ID, p.SessionID)
}

// Bootstrap tạo admin đầu tiên khi bảng rỗng: mật khẩu từ env, hoặc sinh ngẫu nhiên (trả để in một lần).
func (s *Service) Bootstrap(ctx context.Context, username, envPassword string) (generated string, created bool, err error) {
	n, err := s.Store.Count(ctx)
	if err != nil || n > 0 {
		return "", false, err
	}
	pw := envPassword
	if pw == "" {
		if pw, err = GenerateTempPassword(20); err != nil {
			return "", false, err
		}
		generated = pw
	} else if len([]rune(pw)) < MinPasswordLen {
		return "", false, ErrWeakPassword
	}
	h, err := HashPassword(pw)
	if err != nil {
		return "", false, err
	}
	exp := s.Now().Add(time.Duration(s.Cfg.TempPwHours) * time.Hour)
	_, err = s.Store.Insert(ctx, UserRow{Username: username, FullName: "Administrator", Role: "admin",
		PasswordHash: h, MustChange: true, TempExpires: &exp}, "bootstrap")
	return generated, err == nil, err
}
