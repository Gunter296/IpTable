-- Theo D-258: các cột nhận giá trị uint32 của Linux (metric route, uid, gid) đổi int -> bigint
-- để không tràn khi COPY (vd. metric 4294967295, uid/gid 4294967294). Mở rộng kiểu, không mất dữ liệu.
ALTER TABLE route ALTER COLUMN metric TYPE bigint;
ALTER TABLE local_user ALTER COLUMN uid TYPE bigint;
ALTER TABLE local_user ALTER COLUMN gid TYPE bigint;
ALTER TABLE local_group ALTER COLUMN gid TYPE bigint;
