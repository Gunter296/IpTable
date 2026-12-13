-- Siêu dữ liệu ruleset theo snapshot (D-231): nguồn (backend, tool_version, origin, section, family_scope) và
-- capture_quality không nằm ở bảng tầng 2 (dùng chung giữa snapshot) nhưng nằm trong input_hash của Engine.
CREATE TABLE snapshot_ruleset (
    snapshot_id bigint NOT NULL REFERENCES snapshot ON DELETE CASCADE,
    ord int NOT NULL,
    section_code text NOT NULL,
    origin text NOT NULL CHECK (origin IN ('runtime','persistent')),
    source jsonb NOT NULL,
    capture_quality jsonb NOT NULL,
    sets_section text,
    PRIMARY KEY (snapshot_id, ord)
);
