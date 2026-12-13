package query

import (
	"fmt"
	"net"
	"sort"
	"strings"
	"time"
)

// Mode chọn tập trường được phép.
type Mode int

// Các chế độ truy vấn.
const (
	ModeRule Mode = iota
	ModeTrace
)

// Kind là kiểu giá trị của trường.
type Kind int

// Các kiểu trường.
const (
	KText Kind = iota
	KNum
	KCIDR
	KTime
)

// fieldKinds liệt kê trường theo chế độ.
var fieldKinds = map[Mode]map[string]Kind{
	ModeRule: {"host": KText, "chain": KText, "table": KText, "port": KNum, "src": KCIDR, "dst": KCIDR,
		"proto": KText, "action": KText, "severity": KText, "policy": KText, "origin": KText},
	ModeTrace: {"src": KCIDR, "dst": KCIDR, "proto": KText, "dport": KNum, "host": KText, "time": KTime},
}

// opsByKind liệt kê toán tử hợp lệ theo kiểu.
var opsByKind = map[Kind][]string{
	KText: {"=", "!=", "LIKE"}, KNum: {"=", "!=", ">", "<"}, KCIDR: {"=", "!="}, KTime: {"=", ">", "<"},
}

// Expr là nút của cây biểu thức.
type Expr interface{ isExpr() }

// Cond là một điều kiện trường-toán tử-giá trị.
type Cond struct {
	Field string
	Op    string
	Kind  Kind
	Str   string
	Num   int
	Pos   int
}

// Bin là AND/OR của hai biểu thức.
type Bin struct {
	Op   string
	L, R Expr
}

func (Cond) isExpr() {}
func (Bin) isExpr()  {}

// parser giữ trạng thái duyệt token.
type parser struct {
	toks   []token
	i      int
	fields map[string]Kind
}

// Parse phân tích src theo mode; trả *SyntaxError (có Pos) khi sai.
func Parse(src string, mode Mode) (Expr, error) {
	toks, err := lex(src)
	if err != nil {
		return nil, err
	}
	if toks[0].kind == tEOF {
		return nil, &SyntaxError{0, "Truy vấn rỗng"}
	}
	p := &parser{toks: toks, fields: fieldKinds[mode]}
	e, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	if t := p.peek(); t.kind != tEOF {
		if t.kind == tRParen {
			return nil, &SyntaxError{t.pos, "Thừa dấu ')'"}
		}
		return nil, &SyntaxError{t.pos, "Cần AND hoặc OR trước '" + tokenText(t) + "'"}
	}
	return e, nil
}

// peek trả token hiện tại.
func (p *parser) peek() token { return p.toks[p.i] }

// next trả token hiện tại và tiến.
func (p *parser) next() token {
	t := p.toks[p.i]
	if t.kind != tEOF {
		p.i++
	}
	return t
}

// tokenText viết lại token để đưa vào thông báo.
func tokenText(t token) string {
	if t.kind == tEOF {
		return "hết truy vấn"
	}
	if t.kind == tString {
		return "'" + t.text + "'"
	}
	return t.text
}

// parseOr: andExpr (OR andExpr)*.
func (p *parser) parseOr() (Expr, error) {
	l, err := p.parseAnd()
	for err == nil && p.peek().kind == tOr {
		p.next()
		var r Expr
		if r, err = p.parseAnd(); err == nil {
			l = Bin{Op: "OR", L: l, R: r}
		}
	}
	return l, err
}

// parseAnd: primary (AND primary)*.
func (p *parser) parseAnd() (Expr, error) {
	l, err := p.parsePrimary()
	for err == nil && p.peek().kind == tAnd {
		p.next()
		var r Expr
		if r, err = p.parsePrimary(); err == nil {
			l = Bin{Op: "AND", L: l, R: r}
		}
	}
	return l, err
}

// parsePrimary: '(' or ')' | cond.
func (p *parser) parsePrimary() (Expr, error) {
	t := p.peek()
	if t.kind != tLParen {
		return p.parseCond()
	}
	p.next()
	e, err := p.parseOr()
	if err != nil {
		return nil, err
	}
	if c := p.peek(); c.kind != tRParen {
		return nil, &SyntaxError{c.pos, "Thiếu dấu ')'"}
	}
	p.next()
	return e, nil
}

// allowedFields trả danh sách trường hợp lệ (đã sắp xếp) để đưa vào thông báo.
func (p *parser) allowedFields() string {
	names := make([]string, 0, len(p.fields))
	for k := range p.fields {
		names = append(names, k)
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}

// parseCond: IDENT op value, kiểm tra trường, toán tử và kiểu giá trị.
func (p *parser) parseCond() (Expr, error) {
	f := p.next()
	if f.kind != tIdent {
		return nil, &SyntaxError{f.pos, "Cần tên trường, gặp '" + tokenText(f) + "'. Trường cho phép: " + p.allowedFields()}
	}
	kind, ok := p.fields[f.text]
	if !ok {
		return nil, &SyntaxError{f.pos, "Trường không hợp lệ '" + f.text + "'. Trường cho phép: " + p.allowedFields()}
	}
	op, err := p.parseOp(f.text, kind)
	if err != nil {
		return nil, err
	}
	v := p.next()
	c := Cond{Field: f.text, Op: op, Kind: kind, Pos: v.pos}
	if err := fillValue(&c, v); err != nil {
		return nil, err
	}
	return c, nil
}

// parseOp đọc toán tử và kiểm tra hợp lệ với kiểu trường; IN bị từ chối với message cố định (D-214).
func (p *parser) parseOp(field string, kind Kind) (string, error) {
	t := p.next()
	switch t.kind {
	case tIn:
		return "", &SyntaxError{t.pos, "Không dùng toán tử IN — hãy dùng '=' kết hợp OR (ví dụ: severity = 'High' OR severity = 'Critical')"}
	case tOp, tLike:
		for _, o := range opsByKind[kind] {
			if o == t.text {
				return t.text, nil
			}
		}
		return "", &SyntaxError{t.pos, fmt.Sprintf("Toán tử '%s' không dùng được với trường '%s' (cho phép: %s)", t.text, field, strings.Join(opsByKind[kind], " "))}
	}
	return "", &SyntaxError{t.pos, "Thiếu toán tử sau trường '" + field + "' (= != > < LIKE)"}
}

// fillValue kiểm tra và gán giá trị theo kiểu trường.
func fillValue(c *Cond, v token) error {
	switch v.kind {
	case tEOF:
		return &SyntaxError{v.pos, "Thiếu giá trị sau toán tử"}
	case tNumber:
		if c.Kind != KNum {
			return &SyntaxError{v.pos, "Trường '" + c.Field + "' cần giá trị dạng chuỗi 'nằm trong dấu nháy'"}
		}
		if v.num > 65535 {
			return &SyntaxError{v.pos, "Số cổng phải trong khoảng 0-65535"}
		}
		c.Num = v.num
		return nil
	case tString:
		if c.Kind == KNum {
			return &SyntaxError{v.pos, "Trường '" + c.Field + "' cần giá trị số"}
		}
		return checkString(c, v)
	}
	return &SyntaxError{v.pos, "Giá trị không hợp lệ '" + tokenText(v) + "'"}
}

// checkString kiểm tra CIDR/thời gian và gán giá trị chuỗi.
func checkString(c *Cond, v token) error {
	c.Str = v.text
	switch c.Kind {
	case KCIDR:
		if _, _, err := net.ParseCIDR(v.text); err != nil && net.ParseIP(v.text) == nil {
			return &SyntaxError{v.pos, "Giá trị không phải IP hoặc CIDR hợp lệ: '" + v.text + "'"}
		}
	case KTime:
		if _, err := time.Parse("2006-01-02 15:04", v.text); err != nil {
			return &SyntaxError{v.pos, "Thời gian phải có dạng 'YYYY-MM-DD HH:MM'"}
		}
	}
	return nil
}
