package webcore

import "context"

// ServiceLabels tra danh bạ asset_service cho các IP chính xác; trả map ip → nhãn (tên service, thiếu thì mã service).
// IP không có trong danh bạ hoặc không có nhãn thì không xuất hiện trong map (để trống).
func (s *Store) ServiceLabels(ctx context.Context, ips []string) (map[string]string, error) {
	out := map[string]string{}
	if len(ips) == 0 {
		return out, nil
	}
	rows, err := s.Pool.Query(ctx, `SELECT host(ip), coalesce(nullif(service_name,''), nullif(service_code,''))
		FROM asset_service WHERE ip = ANY($1::inet[])`, ips)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var ip string
		var label *string
		if err := rows.Scan(&ip, &label); err != nil {
			return out, err
		}
		if label != nil {
			out[ip] = *label
		}
	}
	return out, rows.Err()
}
