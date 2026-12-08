// Package query là bộ phân tích truy vấn kiểu WHERE cho Tìm rule và Forensic (D-202, D-214). Không ghép chuỗi người dùng vào SQL.
package query

import (
	"fmt"
	"strconv"
	"strings"
	"unicode"
)

// SyntaxError là lỗi cú pháp kèm vị trí ký tự (đếm theo rune, từ 0).
type SyntaxError struct {
	Pos int
	Msg string
}

// Error trả message lỗi.
func (e *SyntaxError) Error() string { return fmt.Sprintf("vị trí %d: %s", e.Pos, e.Msg) }

// tokKind là loại token.
type tokKind int

const (
	tIdent tokKind = iota
	tString
	tNumber
	tOp
	tLParen
	tRParen
	tAnd
	tOr
	tLike
	tIn
	tEOF
)

// token là một token kèm vị trí bắt đầu.
type token struct {
	kind tokKind
	text string
	num  int
	pos  int
}

// lex tách chuỗi thành token; gặp ';', '--' hoặc ký tự lạ thì trả SyntaxError.
func lex(src string) ([]token, error) {
	rs := []rune(src)
	var out []token
	for i := 0; i < len(rs); {
		c := rs[i]
		switch {
		case unicode.IsSpace(c):
			i++
		case c == ';':
			return nil, &SyntaxError{i, "Không được dùng dấu ';'"}
		case c == '-' && i+1 < len(rs) && rs[i+1] == '-':
			return nil, &SyntaxError{i, "Không được dùng chú thích '--'"}
		case c == '\'':
			t, n, err := lexString(rs, i)
			if err != nil {
				return nil, err
			}
			out, i = append(out, t), n
		case unicode.IsDigit(c):
			j := i
			for j < len(rs) && unicode.IsDigit(rs[j]) {
				j++
			}
			n, err := strconv.Atoi(string(rs[i:j]))
			if err != nil {
				return nil, &SyntaxError{i, "Số quá lớn"}
			}
			out, i = append(out, token{kind: tNumber, text: string(rs[i:j]), num: n, pos: i}), j
		case unicode.IsLetter(c) || c == '_':
			j := i
			for j < len(rs) && (unicode.IsLetter(rs[j]) || unicode.IsDigit(rs[j]) || rs[j] == '_') {
				j++
			}
			out, i = append(out, wordToken(string(rs[i:j]), i)), j
		default:
			t, n, err := lexSymbol(rs, i)
			if err != nil {
				return nil, err
			}
			out, i = append(out, t), n
		}
	}
	return append(out, token{kind: tEOF, pos: len(rs)}), nil
}

// lexString đọc chuỗi '...' (” là dấu nháy đơn); trả token và vị trí kế tiếp.
func lexString(rs []rune, start int) (token, int, error) {
	var b strings.Builder
	for i := start + 1; i < len(rs); i++ {
		if rs[i] != '\'' {
			b.WriteRune(rs[i])
			continue
		}
		if i+1 < len(rs) && rs[i+1] == '\'' {
			b.WriteRune('\'')
			i++
			continue
		}
		return token{kind: tString, text: b.String(), pos: start}, i + 1, nil
	}
	return token{}, 0, &SyntaxError{start, "Chuỗi chưa đóng dấu nháy đơn"}
}

// wordToken nhận diện từ khoá AND/OR/LIKE/IN (không phân biệt hoa thường), còn lại là tên trường.
func wordToken(w string, pos int) token {
	switch strings.ToUpper(w) {
	case "AND":
		return token{kind: tAnd, text: "AND", pos: pos}
	case "OR":
		return token{kind: tOr, text: "OR", pos: pos}
	case "LIKE":
		return token{kind: tLike, text: "LIKE", pos: pos}
	case "IN":
		return token{kind: tIn, text: "IN", pos: pos}
	}
	return token{kind: tIdent, text: strings.ToLower(w), pos: pos}
}

// lexSymbol đọc toán tử và ngoặc.
func lexSymbol(rs []rune, i int) (token, int, error) {
	switch rs[i] {
	case '(':
		return token{kind: tLParen, text: "(", pos: i}, i + 1, nil
	case ')':
		return token{kind: tRParen, text: ")", pos: i}, i + 1, nil
	case '=', '>', '<':
		return token{kind: tOp, text: string(rs[i]), pos: i}, i + 1, nil
	case '!':
		if i+1 < len(rs) && rs[i+1] == '=' {
			return token{kind: tOp, text: "!=", pos: i}, i + 2, nil
		}
	}
	return token{}, 0, &SyntaxError{i, fmt.Sprintf("Ký tự không hợp lệ '%c'", rs[i])}
}
