package webcore_test

import (
	"context"
	"net/http/httptest"
	"testing"

	"github.com/jackc/pgx/v5"

	"itablev2/engine/internal/db/testdb"
	"itablev2/engine/internal/web/webcore"
)

// TestSearchTimeout: truy vấn vượt statement_timeout → IsTimeout và 504 query_timeout.
func TestSearchTimeout(t *testing.T) {
	s := &webcore.Store{Pool: testdb.New(t), StmtTimeout: "50ms"}
	err := s.ReadTx(context.Background(), func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), "SELECT pg_sleep(2)")
		return err
	})
	if !webcore.IsTimeout(err) {
		t.Fatalf("cần timeout, được %v", err)
	}
	rec := httptest.NewRecorder()
	webcore.Internal(rec, err)
	if rec.Code != 504 || !contains(rec.Body.String(), "query_timeout") {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
}

// contains kiểm tra chuỗi con.
func contains(h, n string) bool {
	for i := 0; i+len(n) <= len(h); i++ {
		if h[i:i+len(n)] == n {
			return true
		}
	}
	return false
}

// TestBands kiểm tra phân hạng theo mốc.
func TestBands(t *testing.T) {
	b := webcore.DefaultBands
	for sc, want := range map[int]string{0: "Low", 19: "Low", 20: "Medium", 39: "Medium", 40: "High", 69: "High", 70: "Critical", 500: "Critical"} {
		if got := b.Band(sc); got != want {
			t.Errorf("%d → %s, cần %s", sc, got, want)
		}
	}
}
