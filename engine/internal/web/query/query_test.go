package query_test

import (
	"errors"
	"strings"
	"testing"

	"itablev2/engine/internal/web/query"
)

// TestParseValid: các truy vấn hợp lệ đều parse được.
func TestParseValid(t *testing.T) {
	for _, src := range []string{
		`port = 22 AND policy = 'PUB-SVC'`,
		`(src = '10.0.0.0/8' OR src = '0.0.0.0/0') AND action != 'DROP'`,
		`host LIKE 'dock-%'`,
		`severity = 'High' OR severity = 'Critical'`,
		`port > 1000 and port < 2000`,
		`PORT = 22`,
		`src = '10.1.2.3'`,
	} {
		if _, err := query.Parse(src, query.ModeRule); err != nil {
			t.Errorf("%q: %v", src, err)
		}
	}
	if _, err := query.Parse(`src = '1.1.1.1' AND dst='10.0.0.1' AND proto='tcp' AND dport=22 AND host='web-a' AND time='2026-12-08 10:00'`, query.ModeTrace); err != nil {
		t.Error(err)
	}
}

// TestParseRejects (Review Focus 2): cú pháp sai → SyntaxError có Pos đúng.
func TestParseRejects(t *testing.T) {
	cases := []struct {
		src  string
		pos  int
		frag string
	}{
		{`port = 22; DROP TABLE x`, 9, ";"},
		{`port = 22 -- x`, 10, "--"},
		{`foo = 1`, 0, "foo"},
		{`port = `, 7, ""},
		{`host = 'abc`, 7, "nháy"},
		{`severity IN ('High')`, 9, "Không dùng toán tử IN"},
		{`port = 'x'`, 7, ""},
		{`host = 5`, 7, ""},
		{`(port = 22`, 10, ")"},
		{`port = 22)`, 9, ")"},
		{`port 22`, 5, "toán tử"},
		{`src = 'not-a-cidr'`, 6, "CIDR"},
		{`port > 22 AND`, 13, ""},
		{``, 0, "rỗng"},
		{`host > 'a'`, 5, ""},
		{`port = 99999`, 7, "0-65535"},
		{`port = 22 OR 'x'`, 13, ""},
	}
	for _, c := range cases {
		_, err := query.Parse(c.src, query.ModeRule)
		var se *query.SyntaxError
		if !errors.As(err, &se) {
			t.Errorf("%q: cần SyntaxError, được %v", c.src, err)
			continue
		}
		if se.Pos != c.pos || !strings.Contains(se.Msg, c.frag) {
			t.Errorf("%q: pos=%d msg=%q, cần pos=%d chứa %q", c.src, se.Pos, se.Msg, c.pos, c.frag)
		}
	}
}

// TestInMessageExact: message của IN đúng chuỗi D-214.
func TestInMessageExact(t *testing.T) {
	_, err := query.Parse(`severity IN ('High')`, query.ModeRule)
	want := "Không dùng toán tử IN — hãy dùng '=' kết hợp OR (ví dụ: severity = 'High' OR severity = 'Critical')"
	var se *query.SyntaxError
	if !errors.As(err, &se) || se.Msg != want {
		t.Fatalf("%v", err)
	}
}

// TestModeFields: trường của Trace không dùng được ở Rule và ngược lại.
func TestModeFields(t *testing.T) {
	if _, err := query.Parse(`dport = 22`, query.ModeRule); err == nil {
		t.Error("dport không thuộc ModeRule")
	}
	if _, err := query.Parse(`chain = 'INPUT'`, query.ModeTrace); err == nil {
		t.Error("chain không thuộc ModeTrace")
	}
}

// TestToSQLParameterized: giá trị người dùng không bao giờ nằm trong chuỗi SQL.
func TestToSQLParameterized(t *testing.T) {
	e, err := query.Parse(`host LIKE 'x%' AND (port = 22 OR severity != 'High') AND src = '10.0.0.0/8'`, query.ModeRule)
	if err != nil {
		t.Fatal(err)
	}
	where, args := query.ToSQL(e, query.RuleColumns, 0)
	if strings.Contains(where, "10.0.0.0") || strings.Contains(where, "'x%'") || strings.Contains(where, "High") {
		t.Fatalf("giá trị lọt vào SQL: %s", where)
	}
	if len(args) != 4 || args[0] != "x%" || args[1] != 22 || args[2] != "High" {
		t.Fatalf("%v", args)
	}
	for _, p := range []string{"$1", "$2", "$3", "$4"} {
		if !strings.Contains(where, p) {
			t.Errorf("thiếu %s: %s", p, where)
		}
	}
	// offset tham số
	_, a2 := query.ToSQL(e, query.RuleColumns, 5)
	w2, _ := query.ToSQL(e, query.RuleColumns, 5)
	if len(a2) != 4 || !strings.Contains(w2, "$6") {
		t.Fatalf("offset: %s", w2)
	}
}
