-- Theo D-259: cột ngày/hạn của /etc/shadow (lastchg, pw_min, pw_max, pw_warn, pw_inactive, expire) đổi int -> bigint
-- để không tràn khi COPY (vd. expire/pw_max = 4294967295). Mở rộng kiểu, không mất dữ liệu.
ALTER TABLE local_user ALTER COLUMN lastchg TYPE bigint;
ALTER TABLE local_user ALTER COLUMN pw_min TYPE bigint;
ALTER TABLE local_user ALTER COLUMN pw_max TYPE bigint;
ALTER TABLE local_user ALTER COLUMN pw_warn TYPE bigint;
ALTER TABLE local_user ALTER COLUMN pw_inactive TYPE bigint;
ALTER TABLE local_user ALTER COLUMN expire TYPE bigint;
