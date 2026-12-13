package main

import (
	"fmt"
	"net"
	"net/http"
	"time"
)

// probeURL đổi địa chỉ nghe (vd 0.0.0.0:8080) thành URL /healthz trên loopback để tự kiểm tra trong container.
func probeURL(listen string) string {
	_, port, err := net.SplitHostPort(listen)
	if err != nil {
		port = "8080"
	}
	return "http://127.0.0.1:" + port + "/healthz"
}

// probe gọi GET url, trả nil khi nhận HTTP 200 trong 3 giây (image distroless không có curl nên dùng lệnh con healthcheck).
func probe(url string) error {
	c := http.Client{Timeout: 3 * time.Second}
	resp, err := c.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthz trả %d", resp.StatusCode)
	}
	return nil
}
