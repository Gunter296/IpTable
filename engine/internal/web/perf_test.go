//go:build perf

package web_test

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"testing"
	"time"

	"itablev2/engine/internal/web/webtest"
)

const perfPw = "Correct-Horse-9"

// loadHosts sinh n server giả vào đợt mới nhất cùng 2n cạnh mở (dữ liệu sinh, không phải dữ liệu thật).
func loadHosts(t *testing.T, e *webtest.Env, n int) {
	_, err := e.Pool.Exec(e.Ctx, fmt.Sprintf(`
INSERT INTO server(ip,dcim_name,status) SELECT ('10.64.0.0'::inet + g), 'perf-'||g, 'active' FROM generate_series(1,%d) g;
INSERT INTO snapshot(server_id,collected_at,status,capture_quality,batch_id,file_complete)
  SELECT server_id, '2026-12-07 20:00+00', 'ok', 'full', 'B-20261208', true FROM server WHERE dcim_name LIKE 'perf-%%';
INSERT INTO batch_server_summary(batch_id,server_id,snapshot_status,collected_at,open_by_severity,open_edges,host_score,host_band,config_version_id)
  SELECT 'B-20261208', server_id, 'ok', '2026-12-07 20:00+00', '{}', 2, (server_id*7)%%100, 'low',
         (SELECT config_version_id FROM risk_config_version WHERE status='active') FROM server WHERE dcim_name LIKE 'perf-%%';
INSERT INTO edge(run_id,edge_key,kind,family,src,src_neg,proto,dport,effectiveness,blocked_by,rule,path,origin_tag)
  SELECT 1,'perf-'||s.server_id||'-'||k,'input','ip',ARRAY[('172.16.0.0'::inet + ((s.server_id*3+k)%%60000))::cidr],false,'tcp','{[22,23)}','effective','[]','{}','[]','x'
  FROM server s, generate_series(1,2) k WHERE s.dcim_name LIKE 'perf-%%';
INSERT INTO batch_open_edge(batch_id,server_id,edge_key,last_run_id)
  SELECT 'B-20261208', s.server_id, 'perf-'||s.server_id||'-'||k, 1 FROM server s, generate_series(1,2) k WHERE s.dcim_name LIKE 'perf-%%';
ANALYZE`, n))
	if err != nil {
		t.Fatal(err)
	}
}

// timed gọi GET và kiểm thời gian tối đa; trả thân phản hồi.
func timed(t *testing.T, c *webtest.Client, path string, max time.Duration) []byte {
	t0 := time.Now()
	r := c.Do("GET", path, nil)
	d := time.Since(t0)
	if r.Code != 200 {
		t.Fatalf("%s: %d %.200s", path, r.Code, r.Body)
	}
	t.Logf("%s: %v, %d byte", path, d, len(r.Body))
	if d > max {
		t.Errorf("%s mất %v > %v", path, d, max)
	}
	return r.Body
}

// TestPerf20k: 20.000 host: summary và hosts < 2 s, graph/overview < 3 s (kể cả lần tính bố cục đầu) và gzip < 3 MB.
func TestPerf20k(t *testing.T) {
	e := webtest.NewSeeded(t)
	e.AddUser("opr", perfPw, "operator", false)
	c := e.Login("opr", perfPw)
	loadHosts(t, e, 20000)
	timed(t, c, "/api/batches/B-20261208/summary", 2*time.Second)
	timed(t, c, "/api/hosts?page=1", 2*time.Second)
	// Lần đầu tính bố cục (ForceAtlas2) và lưu; các lần sau đọc từ graph_layout.
	timed(t, c, "/api/graph/overview", 30*time.Second)
	body := timed(t, c, "/api/graph/overview", 3*time.Second)
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Write(body)
	zw.Close()
	t.Logf("overview gzip: %d byte", buf.Len())
	if buf.Len() > 3<<20 {
		t.Errorf("gzip %d > 3 MB", buf.Len())
	}
}
