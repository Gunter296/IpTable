package ops_test

import (
	"bytes"
	"fmt"
	"mime/multipart"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"itablev2/engine/internal/web/contract"
	"itablev2/engine/internal/web/server"
	"itablev2/engine/internal/web/webtest"
)

const pw = "Correct-Horse-9"

// setup tạo env mẫu với viewer, operator, admin và vài file vận hành của đợt B-20261208.
func setup(t *testing.T, mut func(*server.Config)) (*webtest.Env, *webtest.Client, *webtest.Client, *webtest.Client) {
	e := webtest.NewSeededCfg(t, mut)
	e.AddUser("vic", pw, "viewer", false)
	e.AddUser("opr", pw, "operator", false)
	e.AddUser("adm", pw, "admin", false)
	seedFiles(t, e)
	return e, e.Login("vic", pw), e.Login("opr", pw), e.Login("adm", pw)
}

// seedFiles thay file nạp mẫu của đợt B-20261208 bằng bộ file có đủ loại lỗi.
func seedFiles(t *testing.T, e *webtest.Env) {
	_, err := e.Pool.Exec(e.Ctx, `
DELETE FROM ingest_file WHERE batch_id='B-20261208';
INSERT INTO ingest_file(file_id,batch_id,file_name,source_path,file_sha256,server_ip,status,attempts,error_kind,fail_reason,error) VALUES
 (101,'B-20261208','ok.txt','/x/ok.txt','a1','10.9.0.11','loaded',1,NULL,NULL,NULL),
 (102,'B-20261208','bad1.txt','/x/bad1.txt','a2','10.9.0.12','failed',3,'permanent','parse_error','lỗi cú pháp'),
 (103,'B-20261208','bad2.txt','/x/bad2.txt','a3','10.9.0.13','failed',1,'permanent','duplicate_server_in_batch','trùng server'),
 (104,'B-20261208','stale.txt','/x/stale.txt','a4','10.9.0.14','rejected_stale',0,NULL,NULL,'cũ hơn snapshot hiện tại'),
 (105,'B-20261208','cf.txt','/x/cf.txt','a5','10.9.0.11','collection_failed',1,NULL,NULL,'thu thập lỗi');
SELECT setval('ingest_file_file_id_seq',200)`)
	if err != nil {
		t.Fatal(err)
	}
}

// snap đọc nội dung một snapshot mẫu.
func snap(t *testing.T, name string) []byte {
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "testdata", "snapshots", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// part là một file trong request multipart.
type part struct {
	name string
	data []byte
}

// upload gửi multipart nhiều file tới /api/uploads.
func upload(c *webtest.Client, parts []part, csrf bool) *webtest.Resp {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for _, p := range parts {
		fw, _ := mw.CreatePart(map[string][]string{"Content-Disposition": {fmt.Sprintf(`form-data; name="files"; filename=%q`, p.name)}})
		_, _ = fw.Write(p.data)
	}
	_ = mw.Close()
	return c.Raw("POST", "/api/uploads", bytes.NewReader(buf.Bytes()), mw.FormDataContentType(), csrf)
}

// TestUploadCreatesBatch: hai file hợp lệ + một file không phải .txt → một đợt, 2 file xếp hàng.
func TestUploadCreatesBatch(t *testing.T) {
	e, _, o, _ := setup(t, nil)
	r := upload(o, []part{{"app-b.txt", snap(t, "app-b.txt")}, {"db-c.txt", snap(t, "db-c.txt")}, {"readme.md", []byte("x")}}, true)
	contract.AssertShape(t, "POST /api/uploads", r.Body)
	var out struct {
		BatchID string `json:"batch_id"`
		Files   int
	}
	r.JSON(t, &out)
	if r.Code != 200 || out.Files != 2 || out.BatchID != "2026-11-11T02:10" {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	var st, kind string
	var n int
	_ = e.Pool.QueryRow(e.Ctx, `SELECT status, source_kind, files_expected FROM ingest_batch WHERE batch_id=$1`, out.BatchID).Scan(&st, &kind, &n)
	if st != "waiting" || kind != "web" || n != 2 {
		t.Fatalf("%s %s %d", st, kind, n)
	}
	var q int
	var sp string
	_ = e.Pool.QueryRow(e.Ctx, `SELECT count(*), min(source_path) FROM ingest_file WHERE batch_id=$1 AND status='queued' AND next_attempt_at='infinity'`, out.BatchID).Scan(&q, &sp)
	if q != 2 || !strings.HasPrefix(sp, e.Cfg.UploadDir) {
		t.Fatalf("%d %s", q, sp)
	}
	if rows := e.AuditRows("upload_snapshots"); len(rows) != 1 || rows[0]["result"] != "ok" {
		t.Fatalf("%v", rows)
	}
	// gửi lại cùng file → gộp vào đợt, không thêm file trùng sha256
	upload(o, []part{{"app-b.txt", snap(t, "app-b.txt")}}, true)
	_ = e.Pool.QueryRow(e.Ctx, `SELECT count(*) FROM ingest_file WHERE batch_id=$1`, out.BatchID).Scan(&q)
	if q != 2 {
		t.Fatalf("trùng sha256 phải bị bỏ: %d", q)
	}
}

// TestUploadPathTraversal: tên file chứa ../ hoặc \ chỉ ghi trong thư mục tạm riêng; file ẩn bị bỏ.
func TestUploadPathTraversal(t *testing.T) {
	e, _, o, _ := setup(t, nil)
	r := upload(o, []part{{"../../escape.txt", snap(t, "app-b.txt")}, {`..\..\win.txt`, snap(t, "db-c.txt")}, {".hidden.txt", []byte("h")}}, true)
	if r.Code != 200 {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	root := filepath.Dir(e.Cfg.UploadDir)
	_ = filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() && !strings.HasPrefix(p, e.Cfg.UploadDir) {
			t.Fatalf("file ngoài thư mục upload: %s", p)
		}
		return nil
	})
	var names []string
	rows, _ := e.Pool.Query(e.Ctx, `SELECT file_name FROM ingest_file WHERE batch_id LIKE '2026-11-11%' ORDER BY 1`)
	for rows.Next() {
		var n string
		_ = rows.Scan(&n)
		names = append(names, n)
	}
	if strings.Join(names, ",") != "escape.txt,win.txt" {
		t.Fatalf("%v", names)
	}
	fi, err := os.Stat(e.Cfg.UploadDir)
	if err != nil || fi.Mode().Perm()&0o077 != 0 {
		t.Fatalf("thư mục upload phải 0700: %v %v", fi, err)
	}
}

// TestUploadLimits: vượt số file hoặc dung lượng → 413, không tạo đợt, không để lại thư mục tạm.
func TestUploadLimits(t *testing.T) {
	e, _, o, _ := setup(t, func(c *server.Config) { c.MaxUploadFiles = 1; c.MaxUploadBytes = 64 << 10 })
	var before int
	_ = e.Pool.QueryRow(e.Ctx, `SELECT count(*) FROM ingest_batch`).Scan(&before)
	if r := upload(o, []part{{"a.txt", []byte("x")}, {"b.txt", []byte("y")}}, true); r.Code != 413 {
		t.Fatalf("quá số file: %d %s", r.Code, r.Body)
	}
	if r := upload(o, []part{{"a.txt", bytes.Repeat([]byte("x"), 2<<20)}}, true); r.Code != 413 {
		t.Fatalf("quá dung lượng: %d %s", r.Code, r.Body)
	}
	if ents, _ := os.ReadDir(e.Cfg.UploadDir); len(ents) != 0 {
		t.Fatalf("còn thư mục tạm: %v", ents)
	}
	var n int
	_ = e.Pool.QueryRow(e.Ctx, `SELECT count(*) FROM ingest_batch`).Scan(&n)
	if n != before {
		t.Fatalf("không được tạo đợt: %d", n)
	}
}

// TestUploadRBACAndInput: viewer 403, thiếu CSRF 403, không có file hợp lệ 400, tên trùng 400.
func TestUploadRBACAndInput(t *testing.T) {
	_, v, o, _ := setup(t, nil)
	if r := upload(v, []part{{"a.txt", []byte("x")}}, true); r.Code != 403 {
		t.Fatalf("viewer: %d", r.Code)
	}
	if r := upload(o, []part{{"a.txt", []byte("x")}}, false); r.Code != 403 {
		t.Fatalf("thiếu CSRF: %d", r.Code)
	}
	if r := upload(o, []part{{"a.md", []byte("x")}}, true); r.Code != 400 {
		t.Fatalf("không có .txt: %d", r.Code)
	}
	if r := upload(o, []part{{"a.txt", []byte("x")}, {"a.txt", []byte("y")}}, true); r.Code != 400 {
		t.Fatalf("tên trùng: %d", r.Code)
	}
	if r := o.Do("POST", "/api/uploads", map[string]string{"a": "b"}); r.Code != 400 {
		t.Fatalf("không multipart: %d", r.Code)
	}
}

// filesResp là phản hồi danh sách file.
type filesResp struct {
	Items []struct {
		ID, Server, Status string
		Attempts           int
		ErrorType          *string `json:"error_type"`
		LastError          *string `json:"last_error"`
		Requeueable        bool
	}
	Total      int
	ErrorTypes []struct {
		Type  string
		Count int
	} `json:"error_types"`
}

// TestFilesDefaultErrors: mặc định chỉ file lỗi; error_types đếm theo loại.
func TestFilesDefaultErrors(t *testing.T) {
	_, _, o, _ := setup(t, nil)
	r := o.Do("GET", "/api/batches/B-20261208/files", nil)
	contract.AssertShape(t, "GET /api/batches/{id}/files", r.Body)
	var f filesResp
	r.JSON(t, &f)
	if r.Code != 200 || f.Total != 4 || len(f.ErrorTypes) != 4 {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	for _, it := range f.Items {
		if it.Status == "loaded" {
			t.Fatalf("file loaded không phải lỗi: %+v", it)
		}
	}
	r = o.Do("GET", "/api/batches/B-20261208/files?error_type=parse_error", nil)
	r.JSON(t, &f)
	if f.Total != 1 || f.Items[0].Server != "app-b (10.9.0.12)" || !f.Items[0].Requeueable || f.Items[0].Attempts != 3 {
		t.Fatalf("%s", r.Body)
	}
}

// TestFilesStatusAll: status=all trả mọi trạng thái; status cụ thể lọc đúng; đợt lạ 404.
func TestFilesStatusAll(t *testing.T) {
	_, v, o, _ := setup(t, nil)
	var f filesResp
	o.Do("GET", "/api/batches/B-20261208/files?status=all", nil).JSON(t, &f)
	if f.Total != 5 {
		t.Fatalf("all: %d", f.Total)
	}
	o.Do("GET", "/api/batches/B-20261208/files?status=loaded", nil).JSON(t, &f)
	if f.Total != 1 || f.Items[0].Requeueable {
		t.Fatalf("loaded: %+v", f)
	}
	if r := o.Do("GET", "/api/batches/KHONG-CO/files", nil); r.Code != 404 {
		t.Fatalf("%d", r.Code)
	}
	if r := v.Do("GET", "/api/batches/B-20261208/files", nil); r.Code != 403 {
		t.Fatalf("viewer: %d", r.Code)
	}
}

// TestRequeueSkipsNonRequeueable: file failed → queued; file khác vào skipped; đợt completed mở lại thành waiting.
func TestRequeueSkipsNonRequeueable(t *testing.T) {
	e, v, o, _ := setup(t, nil)
	r := o.Do("POST", "/api/batches/B-20261208/requeue", map[string]any{"file_ids": []string{"BF-102", "BF-101", "BF-999"}})
	contract.AssertShape(t, "POST /api/batches/{id}/requeue", r.Body)
	var out struct{ Requeued, Skipped []string }
	r.JSON(t, &out)
	if r.Code != 200 || len(out.Requeued) != 1 || out.Requeued[0] != "BF-102" || len(out.Skipped) != 2 {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	var st, bst string
	var att int
	_ = e.Pool.QueryRow(e.Ctx, `SELECT status, attempts FROM ingest_file WHERE file_id=102`).Scan(&st, &att)
	_ = e.Pool.QueryRow(e.Ctx, `SELECT status FROM ingest_batch WHERE batch_id='B-20261208'`).Scan(&bst)
	if st != "queued" || att != 0 || bst != "waiting" {
		t.Fatalf("%s %d %s", st, att, bst)
	}
	if rows := e.AuditRows("requeue_files"); len(rows) != 1 || rows[0]["object"] != "batch:B-20261208 (1 files)" {
		t.Fatalf("%v", rows)
	}
	if r := v.Do("POST", "/api/batches/B-20261208/requeue", map[string]any{"file_ids": []string{"BF-103"}}); r.Code != 403 {
		t.Fatalf("viewer: %d", r.Code)
	}
}

// TestRequeueAllMatching: all_matching theo bộ lọc error_type.
func TestRequeueAllMatching(t *testing.T) {
	_, _, o, _ := setup(t, nil)
	r := o.Do("POST", "/api/batches/B-20261208/requeue", map[string]any{"all_matching": true, "error_type": "duplicate_server_in_batch"})
	var out struct{ Requeued, Skipped []string }
	r.JSON(t, &out)
	if len(out.Requeued) != 1 || out.Requeued[0] != "BF-103" {
		t.Fatalf("%s", r.Body)
	}
	if r := o.Do("POST", "/api/batches/B-20261208/requeue", map[string]any{}); r.Code != 400 {
		t.Fatalf("thiếu file_ids: %d", r.Code)
	}
}

// TestForceClose: việc dở → failed, ghi người đóng; đợt completed → 409.
func TestForceClose(t *testing.T) {
	e, v, o, _ := setup(t, nil)
	_, err := e.Pool.Exec(e.Ctx, `INSERT INTO ingest_batch(batch_id,status,source_kind) VALUES ('B-open','processing','web');
		INSERT INTO ingest_file(batch_id,file_name,file_sha256,status) VALUES ('B-open','q.txt','z1','queued'),('B-open','p.txt','z2','processing')`)
	if err != nil {
		t.Fatal(err)
	}
	if r := v.Do("POST", "/api/batches/B-open/force-close", nil); r.Code != 403 {
		t.Fatalf("viewer: %d", r.Code)
	}
	r := o.Do("POST", "/api/batches/B-open/force-close", nil)
	contract.AssertShape(t, "POST /api/batches/{id}/force-close", r.Body)
	var n int
	var by string
	_ = e.Pool.QueryRow(e.Ctx, `SELECT count(*) FROM ingest_file WHERE batch_id='B-open' AND status='failed' AND fail_reason='batch_force_closed'`).Scan(&n)
	_ = e.Pool.QueryRow(e.Ctx, `SELECT coalesce(force_closed_by,'') FROM ingest_batch WHERE batch_id='B-open'`).Scan(&by)
	if r.Code != 200 || n != 2 || by != "opr" {
		t.Fatalf("%d %d %s", r.Code, n, by)
	}
	if r := o.Do("POST", "/api/batches/B-20261208/force-close", nil); r.Code != 409 {
		t.Fatalf("đợt completed: %d", r.Code)
	}
	if r := o.Do("POST", "/api/batches/khong-co/force-close", nil); r.Code != 404 {
		t.Fatalf("%d", r.Code)
	}
}

// TestEventsAndAckKeepsFirst: mức High/Medium/Low; xác nhận lần đầu giữ nguyên người, lần hai không đổi.
func TestEventsAndAckKeepsFirst(t *testing.T) {
	_, v, o, a := setup(t, nil)
	r := o.Do("GET", "/api/ops/events", nil)
	contract.AssertShape(t, "GET /api/ops/events", r.Body)
	var ev struct {
		Items []struct {
			ID, Level, Message string
			AckBy              *string `json:"ack_by"`
		}
		Total int
	}
	r.JSON(t, &ev)
	if ev.Total != 3 || ev.Items[0].Level != "Medium" || ev.Items[1].Level != "High" || ev.Items[2].Level != "Low" ||
		ev.Items[1].Message != "Host app-b không có snapshot mới" || ev.Items[1].ID != "EV-1" {
		t.Fatalf("%s", r.Body)
	}
	if r := v.Do("GET", "/api/ops/events", nil); r.Code != 403 {
		t.Fatalf("viewer: %d", r.Code)
	}
	ack := o.Do("POST", "/api/ops/events/EV-1/ack", nil)
	contract.AssertShape(t, "POST /api/ops/events/{id}/ack", ack.Body)
	again := a.Do("POST", "/api/ops/events/EV-1/ack", nil)
	var out struct {
		OK    bool
		Event struct {
			AckBy *string `json:"ack_by"`
			AckAt *string `json:"ack_at"`
		}
	}
	again.JSON(t, &out)
	if !out.OK || out.Event.AckBy == nil || *out.Event.AckBy != "opr" || out.Event.AckAt == nil {
		t.Fatalf("giữ người xác nhận đầu: %s", again.Body)
	}
	if r := o.Do("POST", "/api/ops/events/EV-999/ack", nil); r.Code != 404 {
		t.Fatalf("%d", r.Code)
	}
}

// TestStatusAndCleanupToggle: trạng thái, đếm chưa xác nhận (chỉ error/warning), công tắc ghi ops_setting + audit.
func TestStatusAndCleanupToggle(t *testing.T) {
	e, _, o, _ := setup(t, nil)
	r := o.Do("GET", "/api/ops/status", nil)
	contract.AssertShape(t, "GET /api/ops/status", r.Body)
	var st struct {
		Cleanup      struct{ Enabled bool }
		UnackedCount int `json:"unacked_count"`
	}
	r.JSON(t, &st)
	if !st.Cleanup.Enabled || st.UnackedCount != 2 {
		t.Fatalf("%s", r.Body)
	}
	tg := o.Do("POST", "/api/ops/cleanup-toggle", map[string]bool{"enabled": false})
	contract.AssertShape(t, "POST /api/ops/cleanup-toggle", tg.Body)
	var v string
	_ = e.Pool.QueryRow(e.Ctx, `SELECT value::text FROM ops_setting WHERE key='maintenance.schedule_enabled'`).Scan(&v)
	var k int
	_ = e.Pool.QueryRow(e.Ctx, `SELECT count(*) FROM ops_event WHERE kind='maintenance_schedule_paused'`).Scan(&k)
	if v != "false" || k != 1 || len(e.AuditRows("toggle_cleanup")) != 1 {
		t.Fatalf("%s %d", v, k)
	}
	o.Do("GET", "/api/ops/status", nil).JSON(t, &st)
	if st.Cleanup.Enabled {
		t.Fatal("phải tắt")
	}
}

// TestCollectScriptNoExec: script chứa IP hợp lệ, từ chối IP lạ/chèn lệnh; gói ops không phụ thuộc os/exec.
func TestCollectScriptNoExec(t *testing.T) {
	e, _, o, _ := setup(t, nil)
	r := o.Do("POST", "/api/collect-script", map[string]any{"ips": []string{"10.20.4.11", "2001:db8::5"}})
	contract.AssertShape(t, "POST /api/collect-script", r.Body)
	var s struct{ Script string }
	r.JSON(t, &s)
	if !strings.HasPrefix(s.Script, "#!/bin/bash") || !strings.Contains(s.Script, "10.20.4.11") || !strings.Contains(s.Script, "2001:db8::5") {
		t.Fatalf("%s", s.Script)
	}
	for _, bad := range []string{"1.2.3.4; rm -rf /", "$(id)", "a b", "10.0.0.1\n10.0.0.2", "host.example"} {
		if r := o.Do("POST", "/api/collect-script", map[string]any{"ips": []string{bad}}); r.Code != 400 {
			t.Fatalf("%q: %d", bad, r.Code)
		}
	}
	if r := o.Do("POST", "/api/collect-script", map[string]any{"ips": []string{}}); r.Code != 400 {
		t.Fatalf("rỗng: %d", r.Code)
	}
	if rows := e.AuditRows("generate_collect_script"); len(rows) == 0 || rows[0]["object"] != "2 ips" || rows[0]["result"] != "ok" {
		t.Fatalf("%v", rows)
	}
	out, err := exec.Command("go", "list", "-deps", "itablev2/engine/internal/web/ops").Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range strings.Fields(string(out)) {
		if d == "os/exec" {
			t.Fatal("gói ops (và phụ thuộc) không được dùng os/exec")
		}
	}
}
