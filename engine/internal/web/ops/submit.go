package ops

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// submitLock là khoá advisory dùng chung với Ingestion (SUBMIT_LOCK) để nộp/kích hoạt đợt không giẫm nhau.
const (
	submitLockA = 7401
	submitLockB = 1
)

// submitResult là kết quả nộp đợt.
type submitResult struct {
	BatchID string
	Added   int
}

// submit nộp thư mục đã nhận thành đợt (hoặc gộp vào đợt trùng tên) như BatchService.submit của Ingestion.
// Đợt mới và đợt mở lại luôn ở `waiting`: BatchCloser.activate_next kích hoạt và quét header (Web không quét).
func (h *Handler) submit(ctx context.Context, st *staged) (submitResult, error) {
	res := submitResult{BatchID: batchName(st.Files, h.Now())}
	tx, err := h.Core.Pool.Begin(ctx)
	if err != nil {
		return res, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1,$2)`, submitLockA, submitLockB); err != nil {
		return res, err
	}
	if err := upsertBatch(ctx, tx, res.BatchID, len(st.Files), st.Dir); err != nil {
		return res, err
	}
	if res.Added, err = addFiles(ctx, tx, res.BatchID, st.Files); err != nil {
		return res, err
	}
	return res, tx.Commit(ctx)
}

// upsertBatch tạo đợt `waiting` hoặc cộng files_expected vào đợt cùng tên (đợt completed được mở lại thành waiting).
func upsertBatch(ctx context.Context, tx pgx.Tx, name string, n int, ref string) error {
	var status string
	err := tx.QueryRow(ctx, `SELECT status FROM ingest_batch WHERE batch_id=$1`, name).Scan(&status)
	if err == pgx.ErrNoRows {
		_, err = tx.Exec(ctx, `INSERT INTO ingest_batch(batch_id,status,submitted_at,source_kind,source_ref,files_expected)
			VALUES ($1,'waiting',now(),'web',$2,$3)`, name, ref, n)
		return err
	}
	if err != nil {
		return err
	}
	if status == "completed" {
		if _, err := tx.Exec(ctx, `UPDATE ingest_batch SET status='waiting', completed_at=NULL, finished_at=NULL WHERE batch_id=$1`, name); err != nil {
			return err
		}
	}
	_, err = tx.Exec(ctx, `UPDATE ingest_batch SET files_expected=COALESCE(files_expected,0)+$2 WHERE batch_id=$1`, name, n)
	return err
}

// addFiles ghi file ở trạng thái chưa quét (next_attempt_at = infinity), bỏ file có sha256 đã có trong đợt.
func addFiles(ctx context.Context, tx pgx.Tx, batch string, files []stagedFile) (int, error) {
	rows, err := tx.Query(ctx, `SELECT file_sha256 FROM ingest_file WHERE batch_id=$1`, batch)
	if err != nil {
		return 0, err
	}
	known := map[string]bool{}
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			rows.Close()
			return 0, err
		}
		known[s] = true
	}
	rows.Close()
	added := 0
	for _, f := range files {
		if known[f.SHA] {
			continue
		}
		known[f.SHA] = true
		if _, err := tx.Exec(ctx, `INSERT INTO ingest_file(batch_id,file_name,source_path,file_sha256,status,next_attempt_at)
			VALUES ($1,$2,$3,$4,'queued','infinity')`, batch, f.Name, f.Path, f.SHA); err != nil {
			return added, err
		}
		added++
	}
	return added, nil
}
