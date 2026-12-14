package assets_test

import (
	"bytes"
	"mime/multipart"
	"strings"
	"testing"

	"itablev2/engine/internal/web/assets"
	"itablev2/engine/internal/web/contract"
	"itablev2/engine/internal/web/webtest"
)

const pw = "Correct-Horse-9"

// TestParseDictAndList: dict ip→chuỗi/bản ghi và list bản ghi đều được chuẩn hoá; IP sai bị bỏ.
func TestParseDictAndList(t *testing.T) {
	rows, err := assets.Parse([]byte(`{"10.0.0.1":"WEB","10.0.0.2":{"service_code":"DB","purpose":"x"},"bad":"Z","::ffff:10.0.0.3":"MAIL"}`))
	if err != nil || len(rows) != 3 {
		t.Fatalf("%v %+v", err, rows)
	}
	rows, err = assets.Parse([]byte(`[{"ip":"10.0.0.9","service_name":"A"},{"ip":"x"}]`))
	if err != nil || len(rows) != 1 || rows[0].IP != "10.0.0.9" {
		t.Fatalf("%v %+v", err, rows)
	}
	rows, err = assets.Parse([]byte(`[{"instance_ip":"10.9.0.114","service_code":"S"}]`))
	if err != nil || len(rows) != 1 || rows[0].IP != "10.9.0.114" {
		t.Fatalf("instance_ip: %v %+v", err, rows)
	}
	if _, err = assets.Parse([]byte(`{"bad":"x"}`)); err == nil {
		t.Fatal("không có IP hợp lệ phải lỗi")
	}
}

// upload gửi file multipart tới POST /api/assets.
func upload(c *webtest.Client, body string) *webtest.Resp {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, _ := mw.CreateFormFile("file", "instance_services.json")
	_, _ = fw.Write([]byte(body))
	_ = mw.Close()
	return c.Raw("POST", "/api/assets", bytes.NewReader(buf.Bytes()), mw.FormDataContentType(), true)
}

// TestLoadAndList: admin nạp file rồi GET thấy đúng; viewer không được nạp; file sai trả 400.
func TestLoadAndList(t *testing.T) {
	e := webtest.NewSeeded(t)
	e.AddUser("vic", pw, "viewer", false)
	e.AddUser("adm", pw, "admin", false)
	vic, adm := e.Login("vic", pw), e.Login("adm", pw)
	if r := upload(vic, `{"10.0.0.1":"WEB"}`); r.Code != 403 {
		t.Fatalf("viewer nạp: %d", r.Code)
	}
	if r := upload(adm, `not json`); r.Code != 400 {
		t.Fatalf("file sai: %d %s", r.Code, r.Body)
	}
	r := upload(adm, `{"10.0.0.1":{"service_code":"WEB","service_name":"Web"},"10.0.0.2":"DB"}`)
	if r.Code != 200 || !strings.Contains(string(r.Body), `"loaded":2`) {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	contract.AssertShape(t, "POST /api/assets", r.Body)
	g := vic.Do("GET", "/api/assets", nil)
	contract.AssertShape(t, "GET /api/assets", g.Body)
	if !strings.Contains(string(g.Body), `"total":2`) {
		t.Fatalf("%s", g.Body)
	}
}
