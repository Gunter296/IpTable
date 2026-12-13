package server_test

import (
	"io/fs"
	"os"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"
)

var extURL = regexp.MustCompile(`(?i)\b(?:src|href)\s*=\s*["']?\s*(?:https?:)?//`)

// externalRefs trả danh sách file HTML/CSS/JS có src=/href= trỏ ra ngoài (http, https hoặc //).
func externalRefs(fsys fs.FS) ([]string, error) {
	var bad []string
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".html") {
			return err
		}
		b, err := fs.ReadFile(fsys, p)
		if err == nil && extURL.Match(b) {
			bad = append(bad, p)
		}
		return err
	})
	return bad, err
}

// TestNoExternalURLs: bộ kiểm tra bắt được CDN; và bản build thật (nếu đã chạy tools/build_static.sh) không còn URL ngoài.
func TestNoExternalURLs(t *testing.T) {
	bad, _ := externalRefs(fstest.MapFS{
		"ok.html":   {Data: []byte(`<script src="/vendor/vue.js"></script><a href="#x">`)},
		"bad.html":  {Data: []byte(`<script src="https://unpkg.com/vue"></script>`)},
		"bad2.html": {Data: []byte(`<link href='//fonts.googleapis.com/x'>`)},
	})
	if len(bad) != 2 {
		t.Fatalf("bộ kiểm tra không bắt đúng: %v", bad)
	}
	if _, err := os.Stat("../../../../web/static/index.html"); err != nil {
		t.Skip("chưa build web/static (tools/build_static.sh)")
	}
	real, err := externalRefs(os.DirFS("../../../../web/static"))
	if err != nil || len(real) != 0 {
		t.Fatalf("web/static còn URL ngoài: %v %v", real, err)
	}
}
