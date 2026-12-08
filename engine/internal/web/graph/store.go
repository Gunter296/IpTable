package graph

import (
	"context"
	"fmt"
	"net/netip"
	"strings"

	"itablev2/engine/internal/web/webcore"
)

// edgeRow là một cạnh engine đang mở của đợt (đích = server sở hữu cạnh).
type edgeRow struct {
	Key      string
	ServerID int64
	Kind     string
	Proto    string
	Dport    string
	Srcs     []string
	SrcNeg   bool
	Eff      string
	RuleFP   string
}

// Store đọc dữ liệu graph từ DB.
type Store struct {
	Core *webcore.Store
}

const edgeSelect = `SELECT e.edge_key, boe.server_id, coalesce(e.kind,''), coalesce(e.proto,''), coalesce(e.dport::text,''),
	ARRAY(SELECT x::text FROM unnest(e.src) x), coalesce(e.src_neg,false), coalesce(e.effectiveness,''),
	coalesce(e.rule->>'fingerprint','')
	FROM batch_open_edge boe JOIN edge e ON e.run_id=boe.last_run_id AND e.edge_key=boe.edge_key WHERE boe.batch_id=$1`

// scanEdges đọc các dòng cạnh.
func (s *Store) scanEdges(ctx context.Context, sql string, args ...any) ([]edgeRow, error) {
	rows, err := s.Core.Pool.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []edgeRow
	for rows.Next() {
		var r edgeRow
		if err := rows.Scan(&r.Key, &r.ServerID, &r.Kind, &r.Proto, &r.Dport, &r.Srcs, &r.SrcNeg, &r.Eff, &r.RuleFP); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// AllEdges trả mọi cạnh mở của đợt.
func (s *Store) AllEdges(ctx context.Context, batch string) ([]edgeRow, error) {
	return s.scanEdges(ctx, edgeSelect+` ORDER BY boe.server_id, e.edge_key`, batch)
}

// EdgesTouching trả cạnh có đích thuộc serverIDs hoặc có nguồn đúng bằng một IP trong ips (host-nguồn).
func (s *Store) EdgesTouching(ctx context.Context, batch string, serverIDs []int64, ips []string) ([]edgeRow, error) {
	cidrs := make([]string, 0, len(ips))
	for _, ip := range ips {
		if a, err := netip.ParseAddr(ip); err == nil {
			cidrs = append(cidrs, netip.PrefixFrom(a, a.BitLen()).String())
		}
	}
	q := edgeSelect + ` AND (boe.server_id = ANY($2) OR (e.src && $3::text[]::cidr[]
		AND EXISTS (SELECT 1 FROM unnest(e.src) s WHERE s = ANY($3::text[]::cidr[])))) ORDER BY boe.server_id, e.edge_key`
	return s.scanEdges(ctx, q, batch, serverIDs, cidrs)
}

// HostsByIP trả server_id (đang có mặt trong đợt) theo chuỗi IP, cho các IP đã cho.
func (s *Store) HostsByIP(ctx context.Context, batch string, ips []string) (map[string]int64, error) {
	out := map[string]int64{}
	if len(ips) == 0 {
		return out, nil
	}
	rows, err := s.Core.Pool.Query(ctx, `SELECT host(s.ip), s.server_id FROM server s
		JOIN batch_server_summary b ON b.server_id=s.server_id AND b.batch_id=$1
		WHERE s.status='active' AND host(s.ip) = ANY($2)`, batch, ips)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var ip string
		var id int64
		if err := rows.Scan(&ip, &id); err != nil {
			return nil, err
		}
		out[ip] = id
	}
	return out, rows.Err()
}

// RuleSeverity trả rank severity cao nhất của finding mở (không ngoại lệ) theo (server, fingerprint rule); serverIDs nil = mọi server.
func (s *Store) RuleSeverity(ctx context.Context, b webcore.Batch, serverIDs []int64) (map[string]int, error) {
	q := fmt.Sprintf(`SELECT bof.server_id, f.subject->'rule'->>'fingerprint', lower(coalesce(f.severity,''))
		FROM batch_open_finding bof JOIN finding f ON f.run_id=bof.last_run_id AND f.finding_key=bof.finding_key
		WHERE bof.batch_id=$1 AND f.subject->'rule'->>'fingerprint' IS NOT NULL AND ($2::bigint[] IS NULL OR bof.server_id = ANY($2))
		AND NOT %s`, webcore.ExceptionActive("bof", "$3"))
	rows, err := s.Core.Pool.Query(ctx, q, b.ID, serverIDs, b.Completed)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var id int64
		var fp, sev string
		if err := rows.Scan(&id, &fp, &sev); err != nil {
			return nil, err
		}
		k := sevKey(id, fp)
		if r := webcore.SeverityRank[sev]; r > out[k] {
			out[k] = r
		}
	}
	return out, rows.Err()
}

// splitCIDR tách phần địa chỉ của chuỗi CIDR; ok=true nếu là một địa chỉ đơn (/32 hoặc /128).
func splitCIDR(c string) (addr string, single bool) {
	pf, err := netip.ParsePrefix(c)
	if err != nil {
		return "", false
	}
	return pf.Addr().String(), pf.Bits() == pf.Addr().BitLen()
}

// portLabel đổi multirange "{[22,23),[80,81)}" thành "22,80" (dải "a-b").
func portLabel(mr string) string {
	mr = strings.Trim(mr, "{}")
	if mr == "" {
		return "*"
	}
	var parts []string
	for _, r := range strings.Split(mr, "),") {
		r = strings.Trim(r, "[)( ")
		lo, hi, ok := strings.Cut(r, ",")
		if !ok {
			continue
		}
		parts = append(parts, rangeText(lo, hi))
	}
	return strings.Join(parts, ",")
}

// rangeText viết một dải [lo,hi) thành "lo" hoặc "lo-(hi-1)".
func rangeText(lo, hi string) string {
	var l, h int
	fmt.Sscan(lo, &l)
	fmt.Sscan(hi, &h)
	if h-1 <= l {
		return fmt.Sprint(l)
	}
	return fmt.Sprintf("%d-%d", l, h-1)
}

// sevKey là khoá tra severity theo (server, fingerprint rule).
func sevKey(serverID int64, fp string) string { return fmt.Sprintf("%d/%s", serverID, fp) }
