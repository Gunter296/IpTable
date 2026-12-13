package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestProbeURL: địa chỉ nghe 0.0.0.0/rỗng được đổi thành 127.0.0.1 để tự kiểm tra.
func TestProbeURL(t *testing.T) {
	cases := map[string]string{"0.0.0.0:8080": "http://127.0.0.1:8080/healthz", ":9000": "http://127.0.0.1:9000/healthz",
		"127.0.0.1:8080": "http://127.0.0.1:8080/healthz"}
	for in, want := range cases {
		if got := probeURL(in); got != want {
			t.Errorf("%s -> %s", in, got)
		}
	}
}

// TestProbeHealthy: 200 là khoẻ, 503 là lỗi.
func TestProbeHealthy(t *testing.T) {
	code := 200
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(code) }))
	defer ts.Close()
	if err := probe(ts.URL + "/healthz"); err != nil {
		t.Fatal(err)
	}
	code = 503
	if err := probe(ts.URL + "/healthz"); err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatal(err)
	}
	if err := probe("http://127.0.0.1:1/healthz"); err == nil {
		t.Fatal("kết nối hỏng phải lỗi")
	}
}
