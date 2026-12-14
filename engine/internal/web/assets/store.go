// Package assets phục vụ danh bạ tài sản IP–service (bảng asset_service): xem và nạp lại từ file JSON qua Web.
package assets

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// maxListItems là số dòng tối đa GET trả về.
const maxListItems = 200

// ErrBadFile báo file không phải JSON danh bạ hợp lệ hoặc không có IP hợp lệ nào.
var ErrBadFile = errors.New("assets: file không hợp lệ")

// Asset là một dòng danh bạ.
type Asset struct {
	IP          string  `json:"ip"`
	ServiceCode *string `json:"service_code"`
	ServiceName *string `json:"service_name"`
	Purpose     *string `json:"purpose"`
}

// Summary là phản hồi GET /api/assets.
type Summary struct {
	Total    int     `json:"total"`
	LoadedAt *string `json:"loaded_at"`
	Source   *string `json:"source"`
	Items    []Asset `json:"items"`
}

// Store thao tác bảng asset_service.
type Store struct {
	Pool *pgxpool.Pool
	Now  func() time.Time
}

// normIP chuẩn hoá IP như loader (bỏ [], đổi IPv4-mapped IPv6 về IPv4); ok=false nếu không phải IP.
func normIP(v any) (string, bool) {
	s, isStr := v.(string)
	if !isStr {
		return "", false
	}
	a, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(s), "[]"))
	if err != nil {
		return "", false
	}
	return a.Unmap().String(), true
}

// text lấy trường chuỗi của bản ghi; thiếu hoặc không phải chuỗi thì trả nil.
func text(rec map[string]any, k string) *string {
	if s, ok := rec[k].(string); ok {
		return &s
	}
	return nil
}

// ipFields là các tên trường chứa IP trong bản ghi dạng list (theo thứ tự ưu tiên).
var ipFields = []string{"ip", "instance_ip"}

// ipField lấy giá trị IP của bản ghi theo ipFields; không có thì trả nil.
func ipField(m map[string]any) any {
	for _, k := range ipFields {
		if v, ok := m[k]; ok {
			return v
		}
	}
	return nil
}

// Parse chuẩn hoá nội dung JSON (dict ip→bản ghi/chuỗi mã service, hoặc list bản ghi có `ip`/`instance_ip`) thành danh sách
// Asset; dòng IP không hợp lệ bị bỏ, IP trùng thì dòng sau thắng. Trả ErrBadFile nếu không còn dòng nào.
func Parse(data []byte) ([]Asset, error) {
	var doc any
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadFile, err)
	}
	type pair struct {
		ip  any
		rec any
	}
	var pairs []pair
	switch d := doc.(type) {
	case map[string]any:
		for ip, rec := range d {
			pairs = append(pairs, pair{ip, rec})
		}
	case []any:
		for _, it := range d {
			if m, ok := it.(map[string]any); ok {
				pairs = append(pairs, pair{ipField(m), m})
			}
		}
	}
	byIP := map[string]Asset{}
	for _, p := range pairs {
		ip, ok := normIP(p.ip)
		if !ok {
			continue
		}
		rec, isMap := p.rec.(map[string]any)
		if !isMap {
			rec = map[string]any{"service_code": p.rec}
		}
		byIP[ip] = Asset{IP: ip, ServiceCode: text(rec, "service_code"), ServiceName: text(rec, "service_name"), Purpose: text(rec, "purpose")}
	}
	if len(byIP) == 0 {
		return nil, fmt.Errorf("%w: không có IP hợp lệ", ErrBadFile)
	}
	out := make([]Asset, 0, len(byIP))
	for _, a := range byIP {
		out = append(out, a)
	}
	return out, nil
}

// Replace ghi đè toàn bộ asset_service trong một transaction (truy vấn song song luôn thấy bản đủ).
func (s *Store) Replace(ctx context.Context, rows []Asset, source string) error {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `DELETE FROM asset_service`); err != nil {
		return err
	}
	b := &pgx.Batch{}
	for _, a := range rows {
		b.Queue(`INSERT INTO asset_service(ip, service_code, service_name, purpose, source, loaded_at) VALUES ($1::inet,$2,$3,$4,$5,now())`,
			a.IP, a.ServiceCode, a.ServiceName, a.Purpose, source)
	}
	br := tx.SendBatch(ctx, b)
	for range rows {
		if _, err = br.Exec(); err != nil {
			br.Close()
			return err
		}
	}
	if err = br.Close(); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// List trả tổng số dòng, thời điểm nạp gần nhất, tên file nguồn và tối đa maxListItems dòng đầu theo IP.
func (s *Store) List(ctx context.Context) (Summary, error) {
	sum := Summary{Items: []Asset{}}
	var loaded *time.Time
	err := s.Pool.QueryRow(ctx, `SELECT count(*), max(loaded_at), max(source) FROM asset_service`).Scan(&sum.Total, &loaded, &sum.Source)
	if err != nil {
		return sum, err
	}
	if loaded != nil {
		t := loaded.In(time.FixedZone("ICT", 7*3600)).Format("02/01/2006 15:04")
		sum.LoadedAt = &t
	}
	rows, err := s.Pool.Query(ctx, `SELECT host(ip), service_code, service_name, purpose FROM asset_service ORDER BY ip LIMIT $1`, maxListItems)
	if err != nil {
		return sum, err
	}
	defer rows.Close()
	for rows.Next() {
		var a Asset
		if err = rows.Scan(&a.IP, &a.ServiceCode, &a.ServiceName, &a.Purpose); err != nil {
			return sum, err
		}
		sum.Items = append(sum.Items, a)
	}
	return sum, rows.Err()
}

// maxLookup là số dòng tối đa Lookup trả cho một IP/dải.
const maxLookup = 50

// Lookup trả các dòng danh bạ nằm trong target (IP đơn hoặc CIDR), tối đa maxLookup dòng.
// target không phải IP/CIDR (any, dải iprange, nhiều giá trị...) thì trả rỗng: chỉ hiện nơi có service.
func Lookup(ctx context.Context, pool *pgxpool.Pool, target string) ([]Asset, error) {
	out := []Asset{}
	target = strings.TrimSpace(target)
	if p, err := netip.ParsePrefix(target); err == nil {
		target = p.String()
	} else if a, err := netip.ParseAddr(target); err == nil {
		target = a.Unmap().String()
	} else {
		return out, nil
	}
	rows, err := pool.Query(ctx, `SELECT host(ip), service_code, service_name, purpose FROM asset_service WHERE ip <<= $1::inet ORDER BY ip LIMIT $2`, target, maxLookup)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var a Asset
		if err = rows.Scan(&a.IP, &a.ServiceCode, &a.ServiceName, &a.Purpose); err != nil {
			return out, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
