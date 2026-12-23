-- Theo D-278: policy_def chưa có dòng nào trên DB thật (chỉ seed test mới điền), nên nhóm finding rỗng:
-- trang Anomaly trống, lọc nhóm ở Findings/Rules không khớp. Điền nhóm theo catalog (khớp riskcfg.defaultGroups);
-- không ghi đè dòng đã có. Severity mặc định để NULL (riskcfg tự lấy theo cấu hình rủi ro).
INSERT INTO policy_def (policy_code, "group") VALUES
  ('PUB-MGMT', 'exposure'),
  ('ANY-MGMT', 'exposure'),
  ('PUB-WIDE', 'exposure'),
  ('PUB-SVC', 'exposure'),
  ('TUNNEL', 'exposure'),
  ('BROAD-MGMT', 'exposure'),
  ('BROAD', 'exposure'),
  ('ALL-PORTS', 'exposure'),
  ('MANY-PORTS', 'exposure'),
  ('FAKE-PRIVATE', 'exposure'),
  ('BAD-RANGE', 'exposure'),
  ('DOCKER-EXPOSED', 'exposure'),
  ('K8S-NODEPORT-EXPOSED', 'exposure'),
  ('NO-FINAL-DROP', 'chain_host'),
  ('IPV6-BYPASS', 'chain_host'),
  ('FORWARD-OPEN', 'chain_host'),
  ('FORWARD-LATERAL', 'chain_host'),
  ('SHADOWED', 'anomaly'),
  ('DEAD-AFTER-DROP', 'anomaly'),
  ('REDUNDANT', 'anomaly'),
  ('DUPLICATE', 'anomaly'),
  ('DRIFT', 'ops'),
  ('CAPTURE-INCOMPLETE', 'ops'),
  ('COLLECTION-FAILED', 'ops'),
  ('STALE', 'ops'),
  ('K8S-CONTROL-PLANE', 'ops')
ON CONFLICT (policy_code) DO UPDATE SET "group" = EXCLUDED."group" WHERE policy_def."group" IS NULL;
