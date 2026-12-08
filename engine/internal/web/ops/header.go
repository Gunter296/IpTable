package ops

import (
	"bufio"
	"os"
	"strings"
	"time"
)

// headerLines là số dòng đầu được đọc để tìm thời điểm thu thập (như Ingestion HEADER_LINES).
const headerLines = 80

// headerInfo là phần header cần cho tên đợt.
type headerInfo struct {
	CollectedAt time.Time
	OK          bool
}

// readHeader đọc vài dòng đầu của file, lấy thời điểm sau dòng "===== COLLECTED_AT..."; không parse phần còn lại.
func readHeader(p string) headerInfo {
	f, err := os.Open(p)
	if err != nil {
		return headerInfo{}
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	var lines []string
	for sc.Scan() && len(lines) < headerLines {
		lines = append(lines, strings.TrimRight(sc.Text(), "\r\n"))
	}
	for i := 0; i+1 < len(lines); i++ {
		if strings.HasPrefix(lines[i], "===== COLLECTED_AT") {
			t, err := time.Parse(time.RFC3339, strings.TrimSpace(lines[i+1]))
			return headerInfo{CollectedAt: t, OK: err == nil}
		}
	}
	return headerInfo{}
}

// batchName là `YYYY-MM-DDTHH:MM` của collected_at sớm nhất (D-073); không có file nào có → giờ hiện tại (UTC).
func batchName(files []stagedFile, now time.Time) string {
	var min time.Time
	for _, f := range files {
		if f.Header.OK && (min.IsZero() || f.Header.CollectedAt.Before(min)) {
			min = f.Header.CollectedAt
		}
	}
	if min.IsZero() {
		min = now.UTC()
	}
	return min.Format("2006-01-02T15:04")
}
