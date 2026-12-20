-- Theo D-281: nhật ký lỗi có cấu trúc. Mỗi lần nạp file / đánh giá / request web lỗi ghi một dòng (không ghi đè khi thử lại),
-- kèm bước (stage), loại exception, thông điệp, chi tiết (traceback/stack, đuôi stderr Engine, ngữ cảnh) để sửa lỗi.
CREATE TABLE IF NOT EXISTS error_log (
    error_id bigserial PRIMARY KEY,
    source text NOT NULL CHECK (source IN ('ingest_file','eval_queue','worker','web')),
    job_id bigint,
    batch_id text,
    server_id bigint REFERENCES server ON DELETE SET NULL,
    snapshot_id bigint REFERENCES snapshot ON DELETE SET NULL,
    file_name text,
    attempt int,
    stage text NOT NULL,
    error_kind text,
    error_type text,
    message text NOT NULL,
    detail jsonb,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS error_log_batch_idx ON error_log (batch_id, created_at DESC);
CREATE INDEX IF NOT EXISTS error_log_job_idx ON error_log (source, job_id);
CREATE INDEX IF NOT EXISTS error_log_created_idx ON error_log (created_at DESC);

-- Bước gây lỗi lần gần nhất (cột `error` giữ thông điệp một dòng như trước).
ALTER TABLE ingest_file ADD COLUMN IF NOT EXISTS error_stage text;
ALTER TABLE eval_queue ADD COLUMN IF NOT EXISTS error_stage text;
