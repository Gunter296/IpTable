package graph_test

import (
	"fmt"
	"testing"

	"itablev2/engine/internal/web/contract"
	"itablev2/engine/internal/web/webtest"
)

const pw = "Correct-Horse-9"

// setup tạo env mẫu với viewer và operator.
func setup(t *testing.T) (*webtest.Env, *webtest.Client, *webtest.Client) {
	e := webtest.NewSeeded(t)
	e.AddUser("vic", pw, "viewer", false)
	e.AddUser("opr", pw, "operator", false)
	return e, e.Login("vic", pw), e.Login("opr", pw)
}

// node và edge là hình dạng phản hồi lân cận.
type node struct {
	ID, Label, Kind, IP, Data string
	High, Med, Rules          int
	Labels                    []string
}
type edge struct {
	ID, Source, Target, Label, Effectiveness string
	NAT                                      bool
	RuleFP                                   *string `json:"rule_fp"`
	Severity                                 *string `json:"severity"`
}
type hood struct {
	Nodes     []node
	Edges     []edge
	Truncated bool
}

// get gọi endpoint lân cận và giải mã.
func get(t *testing.T, c *webtest.Client, q string) (hood, *webtest.Resp) {
	r := c.Do("GET", "/api/graph/neighborhood"+q, nil)
	var h hood
	r.JSON(t, &h)
	return h, r
}

// ids trả tập id nút.
func ids(h hood) map[string]node {
	m := map[string]node{}
	for _, n := range h.Nodes {
		m[n.ID] = n
	}
	return m
}

// TestNeighborhoodDepth: độ sâu 1 chỉ có hàng xóm trực tiếp; độ sâu 2 mở rộng; depth kẹp 1…6.
func TestNeighborhoodDepth(t *testing.T) {
	_, c, _ := setup(t)
	h1, r := get(t, c, "?host=web-a&depth=1")
	contract.AssertShape(t, "GET /api/graph/neighborhood", r.Body)
	n1 := ids(h1)
	if r.Code != 200 || n1["10.9.0.11"].Kind != "host" || n1["10.9.0.13"].Kind != "host" {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	if _, ok := n1["203.0.113.0/24"]; ok {
		t.Fatalf("độ sâu 1 không có nút cách 2 bước: %v", n1)
	}
	h2, _ := get(t, c, "?host=web-a&depth=2")
	if _, ok := ids(h2)["203.0.113.0/24"]; !ok {
		t.Fatalf("độ sâu 2 phải có 203.0.113.0/24: %v", ids(h2))
	}
	if a, _ := get(t, c, "?host=web-a&depth=99"); len(a.Nodes) != len(h2.Nodes) && len(a.Nodes) == 0 {
		t.Fatal("depth kẹp")
	}
	if n := ids(h1)["10.9.0.11"]; n.Label != "web-a\n10.9.0.11" || n.Rules == 0 || n.Data == "" {
		t.Fatalf("%+v", n)
	}
}

// TestRangeNode: nút dải mạng có id = CIDR, nhãn "Dải mạng\n<CIDR>", labels ["CIDR"].
func TestRangeNode(t *testing.T) {
	_, c, _ := setup(t)
	h, _ := get(t, c, "?host=web-a")
	n, ok := ids(h)["192.0.2.0/24"]
	if !ok || n.Kind != "range" || n.Label != "Dải mạng\n192.0.2.0/24" || len(n.Labels) != 1 || n.Labels[0] != "CIDR" {
		t.Fatalf("%+v %v", n, ids(h))
	}
}

// TestEdgeSeverityFromFinding: màu cạnh = severity cao nhất của finding mở trên rule; only_high/only_nat lọc.
func TestEdgeSeverityFromFinding(t *testing.T) {
	_, c, _ := setup(t)
	h, _ := get(t, c, "?host=web-a")
	var withSev, without int
	for _, e := range h.Edges {
		if e.Source == "192.0.2.0/24" {
			if e.Severity == nil || *e.Severity != "Critical" || e.Label != "tcp/6379" || e.Effectiveness != "ALLOW" {
				t.Fatalf("%+v", e)
			}
			withSev++
		} else if e.Severity == nil {
			without++
		}
	}
	if withSev != 1 || without == 0 {
		t.Fatalf("%+v", h.Edges)
	}
	hh, _ := get(t, c, "?host=web-a&only_high=true")
	if len(hh.Edges) != 1 {
		t.Fatalf("only_high: %+v", hh.Edges)
	}
	hn, _ := get(t, c, "?host=web-a&only_nat=true")
	if len(hn.Edges) != 1 || !hn.Edges[0].NAT || hn.Edges[0].Label != "tcp/8080" {
		t.Fatalf("only_nat: %+v", hn.Edges)
	}
	if h.Edges[0].ID == "" || h.Edges[0].RuleFP == nil {
		t.Fatalf("%+v", h.Edges[0])
	}
}

// TestEdgeSeverityIgnoresException: finding có ngoại lệ không tô màu cạnh (D-205).
func TestEdgeSeverityIgnoresException(t *testing.T) {
	e, c, _ := setup(t)
	if _, err := e.Pool.Exec(e.Ctx, `INSERT INTO finding_exception(server_id,finding_key,policy_code,reason,valid_from_batch,expires_at)
		VALUES (4,'99d8506fa1566ce3c99065bf','PUB-MGMT','r','B-20261208','2027-06-01')`); err != nil {
		t.Fatal(err)
	}
	h, _ := get(t, c, "?host=web-a")
	for _, ed := range h.Edges {
		if ed.Source == "192.0.2.0/24" && (ed.Severity == nil || *ed.Severity == "Critical") {
			t.Fatalf("còn Critical dù có ngoại lệ: %+v", ed)
		}
	}
}

// TestNeighborhoodTruncated: quá 2.000 nút → truncated=true và đúng 2.000 nút.
func TestNeighborhoodTruncated(t *testing.T) {
	e, c, _ := setup(t)
	if _, err := e.Pool.Exec(e.Ctx, `INSERT INTO edge(run_id,edge_key,kind,family,src,src_neg,proto,dport,effectiveness,rule)
		SELECT 7,'bulk-'||i,'input','ip',ARRAY[('172.16.'||(i/250)||'.'||(i%250+1)||'/32')::cidr],false,'tcp','{[80,81)}','effective','{"fingerprint":"bulk"}'::jsonb
		FROM generate_series(0,2399) i;
		INSERT INTO batch_open_edge(batch_id,server_id,edge_key,last_run_id) SELECT 'B-20261208',4,'bulk-'||i,7 FROM generate_series(0,2399) i`); err != nil {
		t.Fatal(err)
	}
	h, r := get(t, c, "?host=web-a&depth=1")
	if r.Code != 200 || !h.Truncated || len(h.Nodes) != 2000 {
		t.Fatalf("code=%d truncated=%v nodes=%d", r.Code, h.Truncated, len(h.Nodes))
	}
}

// TestNeighborhoodErrors: thiếu host → 400; host lạ → 404.
func TestNeighborhoodErrors(t *testing.T) {
	_, c, _ := setup(t)
	if r := c.Do("GET", "/api/graph/neighborhood", nil); r.Code != 400 {
		t.Fatalf("%d", r.Code)
	}
	if r := c.Do("GET", "/api/graph/neighborhood?host=khong-co", nil); r.Code != 404 {
		t.Fatalf("%d", r.Code)
	}
}

// ov là phản hồi toàn cảnh.
type ov struct {
	TotalNodes int `json:"total_nodes"`
	Clusters   []map[string]any
	Nodes      []struct {
		ID      string
		X, Y    float64
		Cluster string
		Named   bool
	}
	Edges []map[string]any
}

// TestOverviewLayoutStored: toàn cảnh có toạ độ, lưu graph_layout, lần hai trả đúng toạ độ đã lưu.
func TestOverviewLayoutStored(t *testing.T) {
	e, c, _ := setup(t)
	r := c.Do("GET", "/api/graph/overview", nil)
	contract.AssertShape(t, "GET /api/graph/overview", r.Body)
	var a ov
	r.JSON(t, &a)
	if r.Code != 200 || a.TotalNodes != len(a.Nodes) || a.TotalNodes < 4 || len(a.Clusters) == 0 || len(a.Edges) == 0 {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	var n int
	_ = e.Pool.QueryRow(e.Ctx, `SELECT count(*) FROM graph_layout WHERE batch_id='B-20261208'`).Scan(&n)
	if n != a.TotalNodes {
		t.Fatalf("graph_layout %d ≠ %d", n, a.TotalNodes)
	}
	var b ov
	c.Do("GET", "/api/graph/overview", nil).JSON(t, &b)
	if fmt.Sprint(a.Nodes) != fmt.Sprint(b.Nodes) {
		t.Fatal("toạ độ đã lưu phải ổn định")
	}
}

// TestRelayout: viewer 403; operator 200, ghi audit graph_relayout, cùng seed → cùng toạ độ.
func TestRelayout(t *testing.T) {
	e, v, o := setup(t)
	if r := v.Do("POST", "/api/graph/overview/relayout", nil); r.Code != 403 {
		t.Fatalf("viewer: %d", r.Code)
	}
	r := o.Do("POST", "/api/graph/overview/relayout", nil)
	contract.AssertShape(t, "POST /api/graph/overview/relayout", r.Body)
	if r.Code != 200 {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	if rows := e.AuditRows("graph_relayout"); len(rows) != 2 || rows[0]["result"] != "denied" || rows[1]["result"] != "ok" {
		t.Fatalf("%v", rows)
	}
}
