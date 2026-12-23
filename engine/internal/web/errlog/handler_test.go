package errlog_test

import (
	"encoding/json"
	"strings"
	"testing"

	"itablev2/engine/internal/web/contract"
	"itablev2/engine/internal/web/webtest"
)

const pw = "Correct-Horse-9"

// seed thêm 3 lỗi: một file parse lỗi, một Engine lỗi của host 10.9.0.11, một lỗi web.
func seed(t *testing.T, e *webtest.Env) {
	_, err := e.Pool.Exec(e.Ctx, `
INSERT INTO error_log(source, job_id, batch_id, server_id, file_name, attempt, stage, error_kind, error_type, message, detail) VALUES
 ('ingest_file', 5, 'B-20261208', NULL, 'bad.txt', 1, 'parse.read', 'permanent', 'ValueError', 'header hỏng', '{"traceback":"Traceback ..."}'),
 ('eval_queue', 7, 'B-20261208', (SELECT server_id FROM server ORDER BY server_id LIMIT 1), NULL, 2, 'engine.policy:SHADOWED',
  'transient_eval', 'EngineExit3', 'panic: index out of range', '{"traceback":"goroutine 1","stderr_tail":"...","exit_code":3}'),
 ('web', NULL, NULL, NULL, NULL, NULL, 'web:GET /api/hosts', NULL, '*pgconn.PgError', 'relation missing', '{"request_id":"abc"}')`)
	if err != nil {
		t.Fatal(err)
	}
}

// TestListFiltersAndStages: lọc theo đợt/nguồn/tiền tố bước, đếm theo bước, đúng hợp đồng.
func TestListFiltersAndStages(t *testing.T) {
	e := webtest.NewSeeded(t)
	e.AddUser("opr", pw, "operator", false)
	seed(t, e)
	c := e.Login("opr", pw)
	r := c.Do("GET", "/api/errors?batch=B-20261208", nil)
	if r.Code != 200 {
		t.Fatalf("code=%d %s", r.Code, r.Body)
	}
	contract.AssertShape(t, "GET /api/errors", r.Body)
	var out struct {
		Total int
		Items []struct {
			ID, Stage, Source string
			Host              *string
		}
		Stages []struct {
			Stage string
			Count int
		}
	}
	r.JSON(t, &out)
	if out.Total != 2 || len(out.Stages) != 2 {
		t.Fatalf("đợt phải có 2 lỗi, 2 bước: %+v", out)
	}
	r = c.Do("GET", "/api/errors?stage=engine.&source=eval_queue", nil)
	r.JSON(t, &out)
	if out.Total != 1 || out.Items[0].Stage != "engine.policy:SHADOWED" || out.Items[0].Host == nil {
		t.Fatalf("lọc tiền tố bước sai: %+v", out)
	}
	if r := c.Do("GET", "/api/errors?source=nope", nil); r.Code != 400 {
		t.Fatalf("nguồn sai phải 400, có %d", r.Code)
	}
}

// TestDetailAndPermissions: chi tiết có traceback; viewer không xem được; id sai -> 404.
func TestDetailAndPermissions(t *testing.T) {
	e := webtest.NewSeeded(t)
	e.AddUser("vic", pw, "viewer", false)
	e.AddUser("opr", pw, "operator", false)
	seed(t, e)
	c := e.Login("opr", pw)
	var list struct{ Items []struct{ ID, Stage string } }
	c.Do("GET", "/api/errors?source=ingest_file", nil).JSON(t, &list)
	r := c.Do("GET", "/api/errors/"+list.Items[0].ID, nil)
	contract.AssertShape(t, "GET /api/errors/{id}", r.Body)
	var d struct {
		Stage  string
		Detail map[string]any
	}
	r.JSON(t, &d)
	if d.Stage != "parse.read" || d.Detail["traceback"] != "Traceback ..." {
		t.Fatalf("chi tiết sai: %s", r.Body)
	}
	if r := c.Do("GET", "/api/errors/ERR-999999", nil); r.Code != 404 {
		t.Fatalf("id sai phải 404, có %d", r.Code)
	}
	if r := e.Login("vic", pw).Do("GET", "/api/errors", nil); r.Code != 403 {
		t.Fatalf("viewer phải 403, có %d", r.Code)
	}
}

// TestInternalErrorHasRequestIDAndIsLogged: lỗi 500 trả mã tra cứu (khớp header) và được ghi error_log nguồn web.
func TestInternalErrorHasRequestIDAndIsLogged(t *testing.T) {
	e := webtest.NewSeeded(t)
	e.AddUser("opr", pw, "operator", false)
	c := e.Login("opr", pw)
	if _, err := e.Pool.Exec(e.Ctx, `ALTER TABLE ops_event RENAME TO ops_event_x`); err != nil {
		t.Fatal(err)
	}
	r := c.Do("GET", "/api/ops/events", nil)
	var body struct {
		Error struct {
			Code      string `json:"code"`
			Message   string `json:"message"`
			RequestID string `json:"request_id"`
		} `json:"error"`
	}
	_ = json.Unmarshal(r.Body, &body)
	id := r.Header.Get("X-Request-ID")
	if r.Code != 500 || id == "" || body.Error.RequestID != id || !strings.Contains(body.Error.Message, id) {
		t.Fatalf("code=%d header=%q body=%s", r.Code, id, r.Body)
	}
	var stage, user, rid string
	err := e.Pool.QueryRow(e.Ctx, `SELECT stage, detail->>'user', detail->>'request_id' FROM error_log WHERE source='web'`).Scan(&stage, &user, &rid)
	if err != nil || stage != "web:GET /api/ops/events" || user != "opr" || rid != id {
		t.Fatalf("error_log web: err=%v stage=%s user=%s rid=%s", err, stage, user, rid)
	}
}
