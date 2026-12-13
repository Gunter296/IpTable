package auth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrNotFound báo không có bản ghi.
var ErrNotFound = errors.New("không tìm thấy")

// UserRow là một dòng web_user.
type UserRow struct {
	ID           int64
	Username     string
	FullName     string
	Role         string
	PasswordHash string
	MustChange   bool
	TempExpires  *time.Time
	FailedCount  int
	LockedUntil  *time.Time
	LastLogin    *time.Time
	Disabled     bool
}

// Store truy cập web_user, web_session.
type Store struct {
	Pool *pgxpool.Pool
}

const userCols = `user_id, username, coalesce(full_name,''), role, password_hash, must_change, temp_expires_at,
	failed_count, locked_until, last_login_at, disabled`

// scanUser đọc một dòng theo userCols.
func scanUser(row pgx.Row) (*UserRow, error) {
	u := &UserRow{}
	err := row.Scan(&u.ID, &u.Username, &u.FullName, &u.Role, &u.PasswordHash, &u.MustChange, &u.TempExpires,
		&u.FailedCount, &u.LockedUntil, &u.LastLogin, &u.Disabled)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return u, err
}

// ByUsername tìm user theo tên đăng nhập.
func (s *Store) ByUsername(ctx context.Context, name string) (*UserRow, error) {
	return scanUser(s.Pool.QueryRow(ctx, `SELECT `+userCols+` FROM web_user WHERE username=$1`, name))
}

// ByID tìm user theo id.
func (s *Store) ByID(ctx context.Context, id int64) (*UserRow, error) {
	return scanUser(s.Pool.QueryRow(ctx, `SELECT `+userCols+` FROM web_user WHERE user_id=$1`, id))
}

// List trả mọi user theo id.
func (s *Store) List(ctx context.Context) ([]*UserRow, error) {
	rows, err := s.Pool.Query(ctx, `SELECT `+userCols+` FROM web_user ORDER BY user_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*UserRow
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// RecordFailure tăng bộ đếm sai; đủ ngưỡng thì khoá tới lockUntil và đặt lại bộ đếm. Trả true nếu vừa khoá.
func (s *Store) RecordFailure(ctx context.Context, id int64, threshold int, lockUntil time.Time) (bool, error) {
	var locked bool
	err := s.Pool.QueryRow(ctx, `UPDATE web_user SET
		failed_count = CASE WHEN failed_count+1 >= $2 THEN 0 ELSE failed_count+1 END,
		locked_until = CASE WHEN failed_count+1 >= $2 THEN $3 ELSE locked_until END
		WHERE user_id=$1 RETURNING failed_count = 0`, id, threshold, lockUntil).Scan(&locked)
	return locked, err
}

// RecordSuccess đặt lại bộ đếm, mở khoá và ghi lần đăng nhập.
func (s *Store) RecordSuccess(ctx context.Context, id int64, at time.Time) error {
	_, err := s.Pool.Exec(ctx, `UPDATE web_user SET failed_count=0, locked_until=NULL, last_login_at=$2 WHERE user_id=$1`, id, at)
	return err
}

// hashToken trả SHA-256 hex của token (session_id lưu dạng hash, D-219).
func hashToken(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:])
}

// CreateSession lưu phiên mới cho user.
func (s *Store) CreateSession(ctx context.Context, tok string, uid int64, now, exp time.Time, ip string) error {
	_, err := s.Pool.Exec(ctx, `INSERT INTO web_session(session_id,user_id,created_at,last_seen_at,expires_at,ip)
		VALUES ($1,$2,$3,$3,$4,NULLIF($5,'')::inet)`, hashToken(tok), uid, now, exp, ip)
	return err
}

// Touch tra phiên còn hạn, gia hạn trượt tới exp và trả user.
func (s *Store) Touch(ctx context.Context, tok string, now, exp time.Time) (*UserRow, error) {
	row := s.Pool.QueryRow(ctx, `UPDATE web_session ws SET last_seen_at=$2, expires_at=$3
		FROM web_user u WHERE ws.session_id=$1 AND ws.expires_at > $2 AND u.user_id=ws.user_id AND NOT u.disabled
		RETURNING u.user_id, u.username, coalesce(u.full_name,''), u.role, u.password_hash, u.must_change,
		u.temp_expires_at, u.failed_count, u.locked_until, u.last_login_at, u.disabled`, hashToken(tok), now, exp)
	return scanUser(row)
}

// DeleteSession xoá một phiên theo token.
func (s *Store) DeleteSession(ctx context.Context, tok string) error {
	_, err := s.Pool.Exec(ctx, `DELETE FROM web_session WHERE session_id=$1`, hashToken(tok))
	return err
}

// DeleteUserSessions xoá mọi phiên của user, trừ phiên giữ lại (keepTok rỗng = xoá hết).
func (s *Store) DeleteUserSessions(ctx context.Context, uid int64, keepTok string) error {
	keep := ""
	if keepTok != "" {
		keep = hashToken(keepTok)
	}
	_, err := s.Pool.Exec(ctx, `DELETE FROM web_session WHERE user_id=$1 AND session_id <> $2`, uid, keep)
	return err
}

// SetPassword đặt mật khẩu mới; temp != nil nghĩa là mật khẩu tạm có hạn.
func (s *Store) SetPassword(ctx context.Context, uid int64, hash string, mustChange bool, tempExp *time.Time) error {
	_, err := s.Pool.Exec(ctx, `UPDATE web_user SET password_hash=$2, must_change=$3, temp_expires_at=$4,
		failed_count=0, locked_until=NULL WHERE user_id=$1`, uid, hash, mustChange, tempExp)
	return err
}

// Count trả số user.
func (s *Store) Count(ctx context.Context) (int, error) {
	var n int
	err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM web_user`).Scan(&n)
	return n, err
}

// Insert tạo user mới, trả id.
func (s *Store) Insert(ctx context.Context, u UserRow, createdBy string) (int64, error) {
	var id int64
	err := s.Pool.QueryRow(ctx, `INSERT INTO web_user(username,full_name,role,password_hash,must_change,temp_expires_at,created_by)
		VALUES ($1,$2,$3,$4,$5,$6,NULLIF($7,'')) RETURNING user_id`,
		u.Username, u.FullName, u.Role, u.PasswordHash, u.MustChange, u.TempExpires, createdBy).Scan(&id)
	return id, err
}

// LoginRecord là một lần đăng nhập gần đây (đọc từ audit_log).
type LoginRecord struct {
	At     time.Time
	IP     string
	UA     string
	Result string
}

// RecentLogins trả tối đa n lần đăng nhập gần nhất của username từ audit_log.
func (s *Store) RecentLogins(ctx context.Context, username string, n int) ([]LoginRecord, error) {
	rows, err := s.Pool.Query(ctx, `SELECT at, coalesce(host(ip),''), coalesce(detail->>'ua',''), result
		FROM audit_log WHERE action='login' AND actor=$1 ORDER BY at DESC, audit_id DESC LIMIT $2`, username, n)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LoginRecord
	for rows.Next() {
		var r LoginRecord
		if err := rows.Scan(&r.At, &r.IP, &r.UA, &r.Result); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ActiveAdminsExcept đếm admin đang hoạt động (không khoá) ngoài user exceptID, khoá hàng để chống đua.
func ActiveAdminsExcept(ctx context.Context, tx pgx.Tx, exceptID int64) (int, error) {
	var n int
	err := tx.QueryRow(ctx, `SELECT count(*) FROM (SELECT 1 FROM web_user WHERE role='admin' AND NOT disabled AND user_id <> $1 FOR UPDATE) x`, exceptID).Scan(&n)
	return n, err
}

// UnlockUser xoá bộ đếm sai và thời hạn khoá tạm.
func (s *Store) UnlockUser(ctx context.Context, id int64) error {
	_, err := s.Pool.Exec(ctx, `UPDATE web_user SET failed_count=0, locked_until=NULL WHERE user_id=$1`, id)
	return err
}
