// Package webcore chứa mô hình đọc dùng chung của các handler Web: đợt, hạng điểm, đối tượng host, ngoại lệ (D-237).
package webcore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"itablev2/engine/internal/web/server"
)

// ErrNotFound báo không có đối tượng được yêu cầu.
var ErrNotFound = errors.New("không tìm thấy")

// Batch là đối tượng đợt trả cho frontend.
type Batch struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	CompletedAt string `json:"completed_at"`
	HostCount   int    `json:"host_count"`
	IsLatest    bool   `json:"is_latest"`
	RiskVersion string `json:"risk_version"`

	Completed time.Time `json:"-"`
}

// Store là điểm vào truy vấn đọc chung.
type Store struct {
	Pool *pgxpool.Pool
	// StmtTimeout là giá trị statement_timeout của truy vấn người dùng (mặc định 10s).
	StmtTimeout string
}

const batchSQL = `
SELECT b.batch_id, b.completed_at,
  (SELECT count(*) FROM batch_server_summary s WHERE s.batch_id=b.batch_id),
  coalesce((SELECT 'v'||min(c.version) FROM batch_server_summary s JOIN risk_config_version c
            ON c.config_version_id=s.config_version_id WHERE s.batch_id=b.batch_id),'')
FROM ingest_batch b WHERE b.status='completed' AND b.completed_at IS NOT NULL`

// ListBatches trả mọi đợt completed, mới nhất trước.
func (s *Store) ListBatches(ctx context.Context) ([]Batch, error) {
	rows, err := s.Pool.Query(ctx, batchSQL+` ORDER BY b.completed_at DESC, b.batch_id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Batch{}
	for rows.Next() {
		var b Batch
		if err := rows.Scan(&b.ID, &b.Completed, &b.HostCount, &b.RiskVersion); err != nil {
			return nil, err
		}
		b.Name, b.CompletedAt, b.IsLatest = b.ID, server.DisplayTime(b.Completed), len(out) == 0
		out = append(out, b)
	}
	return out, rows.Err()
}

// Resolve trả đợt theo id; id rỗng → đợt mới nhất; không có → ErrNotFound.
func (s *Store) Resolve(ctx context.Context, id string) (Batch, error) {
	all, err := s.ListBatches(ctx)
	if err != nil {
		return Batch{}, err
	}
	for _, b := range all {
		if (id == "" && b.IsLatest) || b.ID == id {
			return b, nil
		}
	}
	return Batch{}, ErrNotFound
}

// BatchFromRequest đọc ?batch= và trả đợt; ghi 404 not_found nếu sai và trả ok=false.
func (s *Store) BatchFromRequest(w http.ResponseWriter, r *http.Request) (Batch, bool) {
	b, err := s.Resolve(r.Context(), r.URL.Query().Get("batch"))
	if errors.Is(err, ErrNotFound) {
		server.WriteError(w, http.StatusNotFound, "not_found", "Không tìm thấy đợt.")
		return b, false
	}
	if err != nil {
		Internal(w, err)
		return b, false
	}
	return b, true
}

// Internal ghi lỗi 500 chuẩn (không lộ chi tiết nội bộ).
func Internal(w http.ResponseWriter, err error) {
	if IsTimeout(err) {
		server.RecordError(w, err) // truy vấn chậm cũng vào nhật ký lỗi để biết endpoint nào cần tối ưu (D-281)
		server.WriteError(w, http.StatusGatewayTimeout, "query_timeout", "Truy vấn quá thời gian cho phép (10 giây).")
		return
	}
	server.InternalError(w, err)
}

// Bands là mốc hạng điểm của cấu hình đang dùng.
type Bands struct {
	Medium, High, Critical int
}

// DefaultBands là mốc mặc định theo D-141.
var DefaultBands = Bands{Medium: 20, High: 40, Critical: 70}

// Band trả tên hạng (Low/Medium/High/Critical) của điểm (D-209).
func (b Bands) Band(score int) string {
	switch {
	case score >= b.Critical:
		return "Critical"
	case score >= b.High:
		return "High"
	case score >= b.Medium:
		return "Medium"
	}
	return "Low"
}

// ActiveBands đọc mốc hạng từ bản cấu hình active (content.scoring.bands); thiếu thì dùng mặc định.
func (s *Store) ActiveBands(ctx context.Context) Bands {
	var raw []byte
	err := s.Pool.QueryRow(ctx, `SELECT content FROM risk_config_version WHERE status='active'`).Scan(&raw)
	if err != nil {
		return DefaultBands
	}
	var c struct {
		Scoring struct {
			Bands struct {
				M int `json:"medium_min"`
				H int `json:"high_min"`
				C int `json:"critical_min"`
			} `json:"bands"`
		} `json:"scoring"`
	}
	if json.Unmarshal(raw, &c) != nil || c.Scoring.Bands.C == 0 {
		return DefaultBands
	}
	return Bands{Medium: c.Scoring.Bands.M, High: c.Scoring.Bands.H, Critical: c.Scoring.Bands.C}
}

// OneRow chạy câu truy vấn trả một dòng; ErrNoRows → ErrNotFound.
func OneRow(ctx context.Context, pool *pgxpool.Pool, sql string, args []any, dest ...any) error {
	err := pool.QueryRow(ctx, sql, args...).Scan(dest...)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

// PGPlaceholders trả "$a,$a+1,..." cho n tham số bắt đầu từ start.
func PGPlaceholders(start, n int) string {
	p := make([]string, n)
	for i := range p {
		p[i] = fmt.Sprintf("$%d", start+i)
	}
	return strings.Join(p, ",")
}

// ReadTx chạy fn trong giao dịch chỉ đọc với statement_timeout 10 giây (D-202).
func (s *Store) ReadTx(ctx context.Context, fn func(tx pgx.Tx) error) error {
	tx, err := s.Pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	to := s.StmtTimeout
	if to == "" {
		to = "10s"
	}
	if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout = '"+to+"'"); err != nil {
		return err
	}
	return fn(tx)
}

// IsTimeout báo lỗi do statement_timeout hoặc ngữ cảnh quá hạn.
func IsTimeout(err error) bool {
	var pe *pgconn.PgError
	return errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &pe) && pe.Code == "57014")
}
