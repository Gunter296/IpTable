-- Theo D-280: index cho truy vấn Web ở quy mô 500 server (đo trong sandbox, 350k rule / 275k finding).
-- fw_rule(chain_id): đếm rule theo host, nhóm rule che, Tìm rule đều nối fw_chain → fw_rule theo chain_id;
--   thiếu index thì mỗi host quét toàn bảng (Tổng quan 90 giây → 1,3 giây).
-- finding(run_id, fingerprint của rule): tra finding nặng nhất của một rule (chi tiết rule, trang kết quả Tìm rule).
CREATE INDEX IF NOT EXISTS fw_rule_chain_idx ON fw_rule (chain_id);
CREATE INDEX IF NOT EXISTS finding_rule_fp_idx ON finding (run_id, ((subject->'rule'->>'fingerprint')));
