package riskcfg

import (
	"context"
	"errors"
	"path/filepath"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"itablev2/engine/internal/policyconfig"
	"itablev2/engine/internal/web/server"
)

// Lỗi nghiệp vụ.
var (
	ErrNoDraft = errors.New("không có bản nháp")
)

// advisory khoá tuần tự hoá thay đổi cấu hình rủi ro.
const lockKey = 7402

// Store đọc/ghi risk_config_version.
type Store struct {
	Pool       *pgxpool.Pool
	SchemaPath string
	PolicyYAML string
}

// row là một dòng risk_config_version.
type row struct {
	ID      int64
	Version int
	Body    []byte
	By      string
	At      string
}

// ActiveObj và DraftObj là hai nửa của phản hồi.
type ActiveObj struct {
	Version   int     `json:"version"`
	UpdatedBy string  `json:"updated_by"`
	UpdatedAt string  `json:"updated_at"`
	Content   Content `json:"content"`
}

// DraftObj là bản nháp.
type DraftObj struct {
	UpdatedBy string  `json:"updated_by"`
	UpdatedAt string  `json:"updated_at"`
	Content   Content `json:"content"`
}

// State là phản hồi {active, draft}.
type State struct {
	Active ActiveObj `json:"active"`
	Draft  *DraftObj `json:"draft"`
}

const rowSQL = `SELECT config_version_id, version, content::text, coalesce(activated_by, created_by, ''),
	coalesce(activated_at, created_at) FROM risk_config_version WHERE status=$1 ORDER BY version DESC LIMIT 1`

// load đọc dòng theo trạng thái; nil nếu không có.
func (s *Store) load(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, status string) (*row, error) {
	var r row
	var body string
	var at struct{ t time.Time }
	err := q.QueryRow(ctx, rowSQL, status).Scan(&r.ID, &r.Version, &body, &r.By, &at.t)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	r.Body, r.At = []byte(body), server.DisplayTime(at.t)
	return &r, nil
}

// info đọc nhóm và severity mặc định từ policy_def.
func (s *Store) info(ctx context.Context) Info {
	in := Info{Groups: map[string]string{}, DefaultSev: map[string]string{}}
	rows, err := s.Pool.Query(ctx, `SELECT policy_code, coalesce("group",''), coalesce(default_severity,'') FROM policy_def`)
	if err != nil {
		return in
	}
	defer rows.Close()
	for rows.Next() {
		var c, g, sev string
		if rows.Scan(&c, &g, &sev) == nil {
			in.Groups[c], in.DefaultSev[c] = g, sev
		}
	}
	return in
}

// Get trả {active, draft}; bảng rỗng thì khởi tạo phiên bản 1 từ policy.v1.yaml (D-204). withDraft=false ẩn bản nháp.
func (s *Store) Get(ctx context.Context, withDraft bool) (*State, error) {
	act, err := s.load(ctx, s.Pool, "active")
	if err != nil {
		return nil, err
	}
	if act == nil {
		if act, err = s.bootstrap(ctx); err != nil {
			return nil, err
		}
	}
	info := s.info(ctx)
	st := &State{}
	if st.Active.Content, err = FromBody(act.Body, info); err != nil {
		return nil, err
	}
	st.Active.Version, st.Active.UpdatedBy, st.Active.UpdatedAt = act.Version, act.By, act.At
	if !withDraft {
		return st, nil
	}
	d, err := s.load(ctx, s.Pool, "draft")
	if err != nil || d == nil {
		return st, err
	}
	dc, err := FromBody(d.Body, info)
	st.Draft = &DraftObj{UpdatedBy: d.By, UpdatedAt: d.At, Content: dc}
	return st, err
}

// bootstrap tạo phiên bản 1 active từ file YAML khi bảng chưa có bản active.
func (s *Store) bootstrap(ctx context.Context) (*row, error) {
	body, err := policyconfig.LoadBody(s.PolicyYAML)
	if err != nil {
		return nil, err
	}
	cfg, err := policyconfig.Validate(body, s.schema())
	if err != nil {
		return nil, err
	}
	_, err = s.Pool.Exec(ctx, `INSERT INTO risk_config_version(version,status,content,content_sha256,created_by,activated_by,activated_at)
		VALUES (1,'active',$1::jsonb,$2,'bootstrap','bootstrap',now()) ON CONFLICT DO NOTHING`, string(body), cfg.SHA256)
	if err != nil {
		return nil, err
	}
	return s.load(ctx, s.Pool, "active")
}

// schema trả đường dẫn schema policy config.
func (s *Store) schema() string { return filepath.Join(s.SchemaPath, "policy-config.v1.schema.json") }

// SaveDraft kiểm tra Content, trộn vào body đang active và lưu thành nháp duy nhất; trả trạng thái mới.
func (s *Store) SaveDraft(ctx context.Context, c Content, by string) (*State, error) {
	if _, err := s.Get(ctx, false); err != nil {
		return nil, err
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, lockKey); err != nil {
		return nil, err
	}
	act, err := s.load(ctx, tx, "active")
	if err != nil {
		return nil, err
	}
	body, err := ToBodyInfo(c, act.Body, s.info(ctx))
	if err != nil {
		return nil, err
	}
	cfg, err := policyconfig.Validate(body, s.schema())
	if err != nil {
		return nil, &FieldError{"content", "Cấu hình không hợp lệ: " + err.Error()}
	}
	if _, err := tx.Exec(ctx, `DELETE FROM risk_config_version WHERE status='draft'`); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO risk_config_version(version,status,content,content_sha256,created_by)
		SELECT coalesce(max(version),0)+1,'draft',$1::jsonb,$2,$3 FROM risk_config_version`, string(body), cfg.SHA256, by); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return s.Get(ctx, true)
}

// Apply chuyển nháp thành active (bản active cũ → archived); không có nháp → ErrNoDraft.
func (s *Store) Apply(ctx context.Context, by string) (*State, error) {
	if _, err := s.Get(ctx, false); err != nil {
		return nil, err
	}
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, lockKey); err != nil {
		return nil, err
	}
	d, err := s.load(ctx, tx, "draft")
	if err != nil {
		return nil, err
	}
	if d == nil {
		return nil, ErrNoDraft
	}
	if _, err := tx.Exec(ctx, `UPDATE risk_config_version SET status='archived' WHERE status='active'`); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `UPDATE risk_config_version SET status='active', activated_by=$2, activated_at=now() WHERE config_version_id=$1`, d.ID, by); err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, err
	}
	return s.Get(ctx, true)
}
