// Package trace phục vụ Forensic (POST /api/trace, Task 8): đọc truy vấn, chọn snapshot, gọi engine trace.
package trace

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"itablev2/engine/internal/web/query"
	"itablev2/engine/internal/web/server"
)

// params là tham số đã kiểm tra của một truy vấn Forensic.
type params struct {
	Src, Dst netip.Addr
	Proto    string
	Dport    int
	HostOp   string // "", "=", "LIKE"
	HostVal  string
	At       time.Time // thời điểm cần xem; zero = hiện tại
	Raw      map[string]string
}

// emptyMsg là thông báo khi truy vấn rỗng.
const emptyMsg = "Vui lòng nhập điều kiện truy vấn: src, dst, proto, dport là bắt buộc."

// syntaxErr dựng lỗi cú pháp có vị trí.
func syntaxErr(pos int, msg string) *query.SyntaxError { return &query.SyntaxError{Pos: pos, Msg: msg} }

// parseRequest phân tích q thành params; lỗi là *query.SyntaxError.
func parseRequest(q string, now time.Time) (*params, error) {
	q = strings.TrimSpace(q)
	if q == "" {
		return nil, syntaxErr(0, emptyMsg)
	}
	expr, err := query.Parse(q, query.ModeTrace)
	if err != nil {
		return nil, err
	}
	var conds []query.Cond
	if err := flatten(expr, &conds); err != nil {
		return nil, err
	}
	p := &params{Raw: map[string]string{}, At: now}
	for _, c := range conds {
		if err := p.apply(c); err != nil {
			return nil, err
		}
	}
	return p, p.missing()
}

// flatten gom các điều kiện AND; OR không được hỗ trợ.
func flatten(e query.Expr, out *[]query.Cond) error {
	switch n := e.(type) {
	case query.Bin:
		if n.Op != "AND" {
			return syntaxErr(0, "Forensic chỉ hỗ trợ AND giữa các điều kiện")
		}
		if err := flatten(n.L, out); err != nil {
			return err
		}
		return flatten(n.R, out)
	case query.Cond:
		*out = append(*out, n)
	}
	return nil
}

// apply gán một điều kiện vào params.
func (p *params) apply(c query.Cond) error {
	if _, dup := p.Raw[c.Field]; dup {
		return syntaxErr(c.Pos, "Trường '"+c.Field+"' xuất hiện nhiều lần")
	}
	p.Raw[c.Field] = c.Str
	if c.Kind == query.KNum {
		p.Raw[c.Field] = strconv.Itoa(c.Num)
	}
	if c.Field == "host" {
		return p.setHost(c)
	}
	if c.Op != "=" {
		return syntaxErr(c.Pos, "Forensic chỉ dùng toán tử '=' cho trường '"+c.Field+"'")
	}
	switch c.Field {
	case "src", "dst":
		return p.setAddr(c)
	case "proto":
		return p.setProto(c)
	case "dport":
		p.Dport = c.Num
	case "time":
		t, err := time.ParseInLocation("2006-01-02 15:04", c.Str, server.Saigon())
		if err != nil {
			return syntaxErr(c.Pos, "Thời gian phải có dạng 'YYYY-MM-DD HH:MM'")
		}
		p.At = t
	}
	return nil
}

// setHost gán điều kiện host (= hoặc LIKE).
func (p *params) setHost(c query.Cond) error {
	if c.Op != "=" && c.Op != "LIKE" {
		return syntaxErr(c.Pos, "Trường 'host' chỉ dùng '=' hoặc LIKE")
	}
	p.HostOp, p.HostVal = c.Op, strings.TrimSpace(c.Str)
	return nil
}

// setAddr gán src/dst; CIDR chỉ được là một địa chỉ (/32 hoặc /128).
func (p *params) setAddr(c query.Cond) error {
	a, err := singleAddr(c.Str)
	if err != nil {
		return syntaxErr(c.Pos, "Trường '"+c.Field+"' cần một địa chỉ IP (không phải dải): '"+c.Str+"'")
	}
	if c.Field == "src" {
		p.Src = a
	} else {
		p.Dst = a
	}
	return nil
}

// singleAddr đọc IP hoặc CIDR một địa chỉ.
func singleAddr(s string) (netip.Addr, error) {
	if pf, err := netip.ParsePrefix(s); err == nil {
		if pf.Bits() != pf.Addr().BitLen() {
			return netip.Addr{}, fmt.Errorf("không phải một địa chỉ")
		}
		return pf.Addr().Unmap(), nil
	}
	a, err := netip.ParseAddr(s)
	return a.Unmap(), err
}

// setProto kiểm tra giao thức tcp/udp.
func (p *params) setProto(c query.Cond) error {
	v := strings.ToLower(c.Str)
	if v != "tcp" && v != "udp" {
		return syntaxErr(c.Pos, "proto phải là tcp hoặc udp")
	}
	p.Proto = v
	return nil
}

// missing báo các trường bắt buộc còn thiếu.
func (p *params) missing() error {
	var miss []string
	for _, f := range []string{"src", "dst", "proto", "dport"} {
		if _, ok := p.Raw[f]; !ok {
			miss = append(miss, f)
		}
	}
	if len(miss) == 0 {
		return nil
	}
	return syntaxErr(0, "Thiếu trường bắt buộc cho Forensic: "+strings.Join(miss, ", "))
}
