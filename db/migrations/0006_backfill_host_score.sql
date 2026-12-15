-- Theo D-265: bộ đóng đợt trước đây không ghi host_score/host_band nên mọi server hiện hạng Low.
-- Điền cho các dòng còn NULL từ open_by_severity với trọng số/mốc của cấu hình đã dùng (thiếu thì mặc định D-141), trần 100.
UPDATE batch_server_summary s SET host_score = x.sc,
  host_band = CASE WHEN x.sc >= x.cm THEN 'critical' WHEN x.sc >= x.hm THEN 'high' WHEN x.sc >= x.mm THEN 'medium' ELSE 'low' END
FROM (
  SELECT t.batch_id, t.server_id, t.sc, t.cm, t.hm, t.mm FROM (
    SELECT b.batch_id, b.server_id,
      LEAST(100, coalesce((SELECT sum(coalesce((w.v #>> '{}')::int, CASE lower(e.key) WHEN 'critical' THEN 20 WHEN 'high' THEN 10 WHEN 'medium' THEN 6 WHEN 'low' THEN 2 WHEN 'info' THEN 1 ELSE 0 END) * (e.value #>> '{}')::int)
        FROM jsonb_each(b.open_by_severity) e
        LEFT JOIN LATERAL (SELECT value AS v FROM jsonb_each(coalesce(c.content #> '{scoring,weights}', '{}'::jsonb)) k
                           WHERE lower(k.key) = lower(e.key)) w ON true
        ), 0)) AS sc,
      coalesce((c.content #>> '{scoring,bands,critical_min}')::int, 70) AS cm,
      coalesce((c.content #>> '{scoring,bands,high_min}')::int, 40) AS hm,
      coalesce((c.content #>> '{scoring,bands,medium_min}')::int, 20) AS mm
    FROM batch_server_summary b LEFT JOIN risk_config_version c ON c.config_version_id = b.config_version_id
    WHERE b.host_score IS NULL) t) x
WHERE s.batch_id = x.batch_id AND s.server_id = x.server_id;
