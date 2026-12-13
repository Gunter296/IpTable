package query

import (
	"fmt"
	"strings"
)

// Column mô tả cách một trường được dịch sang SQL: Build nhận toán tử chuẩn và placeholder ($n).
type Column struct {
	Build func(op, p string) string
}

// simple dựng Column so sánh trực tiếp với biểu thức SQL expr (kèm LIKE/IS DISTINCT FROM).
func simple(expr string) Column {
	return Column{Build: func(op, p string) string {
		switch op {
		case "!=":
			return expr + " IS DISTINCT FROM " + p
		case "LIKE":
			return "upper(" + expr + ") LIKE upper(" + p + ")"
		}
		return expr + " " + op + " " + p
	}}
}

// textCI so sánh không phân biệt hoa thường cho trường chữ.
func textCI(expr string) Column {
	return Column{Build: func(op, p string) string {
		switch op {
		case "!=":
			return "lower(" + expr + ") IS DISTINCT FROM lower(" + p + ")"
		case "LIKE":
			return "upper(" + expr + ") LIKE upper(" + p + ")"
		}
		return "lower(" + expr + ") = lower(" + p + ")"
	}}
}

// portCol: "=" đúng khi port thuộc dải của rule hoặc rule mọi port; ">" "<" theo biên dải.
func portCol(col string) Column {
	return Column{Build: func(op, p string) string {
		in := fmt.Sprintf("(%[1]s IS NULL OR %[1]s @> %[2]s::int)", col, p)
		switch op {
		case "!=":
			return "NOT " + in
		case ">":
			return fmt.Sprintf("(%[1]s IS NULL OR upper(%[1]s) - 1 > %[2]s::int)", col, p)
		case "<":
			return fmt.Sprintf("(%[1]s IS NULL OR lower(%[1]s) < %[2]s::int)", col, p)
		}
		return in
	}}
}

// cidrCol: "=" đúng khi giao dải CIDR của rule (cột cidr[]; NULL = mọi địa chỉ).
func cidrCol(col string) Column {
	return Column{Build: func(op, p string) string {
		hit := fmt.Sprintf("(%[1]s IS NULL OR EXISTS (SELECT 1 FROM unnest(%[1]s) x WHERE x && %[2]s::cidr))", col, p)
		if op == "!=" {
			return "NOT " + hit
		}
		return hit
	}}
}

// RuleColumns ánh xạ trường ModeRule sang biểu thức SQL (alias: s server, c fw_chain, r fw_rule, fx finding).
var RuleColumns = map[string]Column{
	"host":     {Build: hostBuild},
	"chain":    simple("c.chain_name"),
	"table":    simple("c.table_name"),
	"port":     portCol("coalesce(r.dport, r.any_port)"),
	"src":      cidrCol("r.src"),
	"dst":      cidrCol("r.dst"),
	"proto":    textCI("r.proto"),
	"action":   textCI("r.verdict_kind"),
	"severity": textCI("fx.severity"),
	"policy":   simple("fx.policy_code"),
	"origin":   textCI("r.origin_tag"),
}

// hostBuild so khớp host theo tên hoặc IP.
func hostBuild(op, p string) string {
	name, ip := "coalesce(nullif(s.dcim_name,''), host(s.ip))", "host(s.ip)"
	switch op {
	case "!=":
		return fmt.Sprintf("(%s IS DISTINCT FROM %s AND %s IS DISTINCT FROM %s)", name, p, ip, p)
	case "LIKE":
		return fmt.Sprintf("(upper(%s) LIKE upper(%s) OR %s LIKE %s)", name, p, ip, p)
	}
	return fmt.Sprintf("(%s = %s OR %s = %s)", name, p, ip, p)
}

// ToSQL dịch cây biểu thức thành mệnh đề WHERE có tham số ($offset+1…) và danh sách đối số.
func ToSQL(e Expr, cols map[string]Column, offset int) (string, []any) {
	var args []any
	var walk func(Expr) string
	walk = func(x Expr) string {
		switch n := x.(type) {
		case Bin:
			return "(" + walk(n.L) + " " + n.Op + " " + walk(n.R) + ")"
		case Cond:
			if n.Kind == KNum {
				args = append(args, n.Num)
			} else {
				args = append(args, n.Str)
			}
			return cols[n.Field].Build(n.Op, fmt.Sprintf("$%d", offset+len(args)))
		}
		return "true"
	}
	return strings.TrimSpace(walk(e)), args
}
