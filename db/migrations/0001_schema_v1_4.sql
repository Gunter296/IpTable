-- ItableV2 schema v1.4 (claude/schema-v1-draft.md; D-081, D-172, D-219). Một file migration cho toàn bộ schema.
-- Mọi bảng tầng 3 có thêm cột `section_code` (D-226) để đóng dòng theo từng section.

-- ===== Web: phiên bản cấu hình (engine_run/eval_queue tham chiếu) =====
CREATE TABLE web_user (
    user_id bigserial PRIMARY KEY, username text NOT NULL UNIQUE, full_name text,
    role text NOT NULL CHECK (role IN ('viewer','operator','admin')),
    password_hash text NOT NULL, must_change boolean NOT NULL DEFAULT false, temp_expires_at timestamptz,
    failed_count int NOT NULL DEFAULT 0, locked_until timestamptz, last_login_at timestamptz,
    disabled boolean NOT NULL DEFAULT false, created_at timestamptz NOT NULL DEFAULT now(), created_by text
);
CREATE TABLE web_session (
    session_id text PRIMARY KEY, user_id bigint NOT NULL REFERENCES web_user ON DELETE CASCADE,
    created_at timestamptz NOT NULL DEFAULT now(), last_seen_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL, ip inet
);
CREATE INDEX web_session_user_idx ON web_session (user_id);
CREATE INDEX web_session_exp_idx ON web_session (expires_at);
CREATE TABLE audit_log (
    audit_id bigserial PRIMARY KEY, at timestamptz NOT NULL DEFAULT now(), actor text, actor_role text,
    action text NOT NULL, object text, result text NOT NULL CHECK (result IN ('ok','denied','error')),
    ip inet, detail jsonb
);
CREATE INDEX audit_log_at_idx ON audit_log (at DESC);
CREATE INDEX audit_log_actor_idx ON audit_log (actor, at DESC);
CREATE INDEX audit_log_action_idx ON audit_log (action, at DESC);
CREATE TABLE risk_config_version (
    config_version_id bigserial PRIMARY KEY, version int NOT NULL UNIQUE,
    status text NOT NULL CHECK (status IN ('draft','active','archived')),
    content jsonb NOT NULL, content_sha256 char(64) NOT NULL, created_by text,
    created_at timestamptz NOT NULL DEFAULT now(), activated_by text, activated_at timestamptz
);
CREATE UNIQUE INDEX risk_config_one_active ON risk_config_version (status) WHERE status = 'active';

-- ===== Server, đợt, file =====
CREATE TABLE server (
    server_id bigserial PRIMARY KEY, ip inet NOT NULL UNIQUE, dcim_name text, manager text,
    os_name text, os_version text, kernel_release text, arch text, extra jsonb,
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','retired')),
    retired_at timestamptz, retired_by text
);
CREATE TABLE ingest_batch (
    batch_id text PRIMARY KEY,
    status text NOT NULL DEFAULT 'completed' CHECK (status IN ('waiting','processing','completed')),
    submitted_at timestamptz, loaded_at timestamptz, started_at timestamptz, completed_at timestamptz,
    finished_at timestamptz, source_kind text CHECK (source_kind IN ('web','local','pull')), source_ref text,
    files_expected int, files_total int NOT NULL DEFAULT 0, loaded int NOT NULL DEFAULT 0,
    duplicate int NOT NULL DEFAULT 0, rejected_stale int NOT NULL DEFAULT 0, failed int NOT NULL DEFAULT 0,
    collection_failed int NOT NULL DEFAULT 0, eval_failed int NOT NULL DEFAULT 0, force_closed_by text
);
CREATE INDEX ingest_batch_status_idx ON ingest_batch (status, submitted_at);
CREATE TABLE snapshot_manifest (
    manifest_id bigserial PRIMARY KEY, server_id bigint NOT NULL REFERENCES server ON DELETE CASCADE,
    manifest_hash text NOT NULL
);
CREATE INDEX snapshot_manifest_idx ON snapshot_manifest (server_id, manifest_hash);
CREATE TABLE snapshot (
    snapshot_id bigserial PRIMARY KEY, server_id bigint NOT NULL REFERENCES server ON DELETE CASCADE,
    manifest_id bigint REFERENCES snapshot_manifest, collected_at timestamptz NOT NULL,
    status text NOT NULL CHECK (status IN ('ok','collection_failed')), error text, capture_quality text,
    file_sha256 text, file_complete boolean, batch_id text REFERENCES ingest_batch
);
CREATE INDEX snapshot_server_idx ON snapshot (server_id, collected_at DESC);
CREATE TABLE ingest_file (
    file_id bigserial PRIMARY KEY, batch_id text REFERENCES ingest_batch, file_name text, source_path text,
    file_sha256 text, server_ip inet, collected_at timestamptz, header_hostname text,
    status text NOT NULL CHECK (status IN ('queued','processing','loaded','collection_failed',
                                           'skipped_duplicate','rejected_stale','failed')),
    fail_reason text, error_kind text CHECK (error_kind IN ('permanent','transient')), error text,
    attempts int NOT NULL DEFAULT 0, next_attempt_at timestamptz, claimed_at timestamptz, claimed_by text,
    snapshot_id bigint REFERENCES snapshot ON DELETE SET NULL, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX ingest_file_sha_idx ON ingest_file (file_sha256) WHERE status IN ('loaded','collection_failed');
CREATE INDEX ingest_file_next_idx ON ingest_file (status, next_attempt_at);
CREATE INDEX ingest_file_batch_idx ON ingest_file (batch_id, status);
CREATE TABLE section_def (
    section_code text PRIMARY KEY, title_prefix text, format text, tier text, target text,
    natural_key text[], hash_ignore jsonb, contract_version text
);
CREATE TABLE section_version (
    version_id bigserial PRIMARY KEY, server_id bigint NOT NULL REFERENCES server ON DELETE CASCADE,
    section_code text NOT NULL, content_hash text NOT NULL, parser_version text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX section_version_idx ON section_version (server_id, section_code, created_at DESC);
CREATE TABLE manifest_section (
    manifest_id bigint NOT NULL REFERENCES snapshot_manifest ON DELETE CASCADE, section_code text NOT NULL,
    status text NOT NULL CHECK (status IN ('ok','not_available','empty','truncated','parse_error','absent')),
    version_id bigint REFERENCES section_version ON DELETE SET NULL, PRIMARY KEY (manifest_id, section_code)
);
CREATE TABLE capture_check (
    snapshot_id bigint NOT NULL REFERENCES snapshot ON DELETE CASCADE, family text NOT NULL,
    table_name text NOT NULL, expected_rules int, captured_rules int NOT NULL,
    PRIMARY KEY (snapshot_id, family, table_name)
);
CREATE TABLE parse_deferred (
    version_id bigint REFERENCES section_version ON DELETE CASCADE, section_code text, table_chain text,
    position int, file_line int, reason text NOT NULL CHECK (reason IN ('syntax_error','unknown_section','parse_error')),
    raw text
);
CREATE INDEX parse_deferred_idx ON parse_deferred (version_id);

-- ===== Tầng 2 =====
CREATE TABLE fw_chain (
    chain_id bigserial PRIMARY KEY, version_id bigint NOT NULL REFERENCES section_version ON DELETE CASCADE,
    source_origin text CHECK (source_origin IN ('runtime','persistent')), family text NOT NULL,
    table_name text NOT NULL, chain_name text NOT NULL, builtin boolean, hook text, priority int, policy text,
    origin_tag text
);
CREATE INDEX fw_chain_idx ON fw_chain (version_id);
CREATE TABLE fw_rule (
    rule_id bigserial PRIMARY KEY, chain_id bigint NOT NULL REFERENCES fw_chain ON DELETE CASCADE,
    version_id bigint NOT NULL REFERENCES section_version ON DELETE CASCADE, position int, file_line int, raw text,
    fingerprint char(16), occurrence int, origin_tag text, verdict_kind text, verdict_target text,
    verdict_options jsonb, proto text, src cidr[], dst cidr[], src_neg boolean, dst_neg boolean, src_set text,
    dst_set text, src_range_raw text, dst_range_raw text, sport int4multirange, dport int4multirange,
    any_port int4multirange, in_if text, out_if text, physdev_in text, physdev_out text, state text[],
    comment text, match jsonb, unmodeled_matches text[], match_precision text, effective_match text,
    warnings jsonb, eval_status text, eval_detail jsonb, extra jsonb
);
CREATE INDEX fw_rule_version_idx ON fw_rule (version_id, fingerprint);
CREATE TABLE fw_rule_activity (
    server_id bigint NOT NULL REFERENCES server ON DELETE CASCADE, rule_key text NOT NULL,
    state text NOT NULL CHECK (state IN ('hit','zero')), state_since timestamptz, last_pkts bigint,
    valid_from timestamptz NOT NULL, valid_to timestamptz
);
CREATE INDEX fw_rule_activity_open ON fw_rule_activity (server_id, rule_key) WHERE valid_to IS NULL;
CREATE TABLE fw_set (
    set_id bigserial PRIMARY KEY, version_id bigint NOT NULL REFERENCES section_version ON DELETE CASCADE,
    name text NOT NULL, type text, family text
);
CREATE INDEX fw_set_idx ON fw_set (version_id);
CREATE TABLE fw_set_member (set_id bigint NOT NULL REFERENCES fw_set ON DELETE CASCADE, member text NOT NULL);
CREATE INDEX fw_set_member_idx ON fw_set_member (set_id);
CREATE TABLE exposure (
    version_id bigint NOT NULL REFERENCES section_version ON DELETE CASCADE,
    kind text CHECK (kind IN ('docker','k8s_nodeport','k8s_lb','hostport')), proto text, port int,
    ref_name text, origin_tag text, rule_id bigint REFERENCES fw_rule ON DELETE CASCADE
);
CREATE INDEX exposure_idx ON exposure (version_id);
CREATE TABLE net_interface (
    iface_id bigserial PRIMARY KEY, version_id bigint NOT NULL REFERENCES section_version ON DELETE CASCADE,
    name text NOT NULL, state text CHECK (state IN ('up','down','unknown')), kind text, addrs jsonb, mac text,
    master text, mtu int
);
CREATE INDEX net_interface_idx ON net_interface (version_id);
CREATE TABLE route (
    version_id bigint NOT NULL REFERENCES section_version ON DELETE CASCADE, family text, table_name text,
    type text, dst text, gateway text, dev text, metric int, scope text, src text, proto text
);
CREATE INDEX route_idx ON route (version_id);
CREATE TABLE ip_rule (
    version_id bigint NOT NULL REFERENCES section_version ON DELETE CASCADE, family text, priority int,
    from_cidr text, to_cidr text, fwmark text, iif text, table_name text
);
CREATE INDEX ip_rule_idx ON ip_rule (version_id);
CREATE TABLE effective_allow (
    version_id bigint NOT NULL REFERENCES section_version ON DELETE CASCADE, src_cidr cidr, proto text,
    dport int4multirange, verdict text, rule_id bigint REFERENCES fw_rule ON DELETE CASCADE
);
CREATE INDEX effective_allow_src ON effective_allow USING gist (src_cidr inet_ops);
CREATE INDEX effective_allow_ver ON effective_allow (version_id);

-- ===== Tầng 3 (D-226: có section_code) =====
CREATE TABLE host_kv (row_id bigserial PRIMARY KEY, server_id bigint NOT NULL REFERENCES server ON DELETE CASCADE,
    valid_from timestamptz NOT NULL, valid_to timestamptz, section_code text NOT NULL, key text NOT NULL, value text);
CREATE TABLE package (row_id bigserial PRIMARY KEY, server_id bigint NOT NULL REFERENCES server ON DELETE CASCADE,
    valid_from timestamptz NOT NULL, valid_to timestamptz, section_code text, name text NOT NULL, version text NOT NULL,
    arch text NOT NULL, install_time timestamptz);
CREATE TABLE systemd_unit (row_id bigserial PRIMARY KEY, server_id bigint NOT NULL REFERENCES server ON DELETE CASCADE,
    valid_from timestamptz NOT NULL, valid_to timestamptz, section_code text, unit text NOT NULL, load text,
    active text, sub text, enabled text, runlevels text);
CREATE TABLE local_user (row_id bigserial PRIMARY KEY, server_id bigint NOT NULL REFERENCES server ON DELETE CASCADE,
    valid_from timestamptz NOT NULL, valid_to timestamptz, section_code text, name text NOT NULL, pw_status text,
    lastchg int, pw_min int, pw_max int, pw_warn int, pw_inactive int, expire int, uid int, gid int, gecos text,
    home text, shell text, groups text[], authkeys int);
CREATE TABLE local_group (row_id bigserial PRIMARY KEY, server_id bigint NOT NULL REFERENCES server ON DELETE CASCADE,
    valid_from timestamptz NOT NULL, valid_to timestamptz, section_code text, name text NOT NULL, gid int,
    members text[]);
CREATE TABLE ssh_key (row_id bigserial PRIMARY KEY, server_id bigint NOT NULL REFERENCES server ON DELETE CASCADE,
    valid_from timestamptz NOT NULL, valid_to timestamptz, section_code text, "user" text NOT NULL, file text NOT NULL,
    fingerprint text NOT NULL, bits int, key_type text, comment text, occurrences int);
CREATE TABLE sudo_rule (row_id bigserial PRIMARY KEY, server_id bigint NOT NULL REFERENCES server ON DELETE CASCADE,
    valid_from timestamptz NOT NULL, valid_to timestamptz, section_code text, source text NOT NULL,
    principal text NOT NULL, rule text NOT NULL, run_as text, nopasswd boolean, commands text);
CREATE TABLE pam_rule (row_id bigserial PRIMARY KEY, server_id bigint NOT NULL REFERENCES server ON DELETE CASCADE,
    valid_from timestamptz NOT NULL, valid_to timestamptz, section_code text, service text, file text NOT NULL,
    line_no int NOT NULL, type text, optional_dash boolean, control text, module text, args text);
CREATE TABLE cron_entry (row_id bigserial PRIMARY KEY, server_id bigint NOT NULL REFERENCES server ON DELETE CASCADE,
    valid_from timestamptz NOT NULL, valid_to timestamptz, section_code text, source_file text NOT NULL,
    owner text NOT NULL, schedule text NOT NULL, command text NOT NULL);
CREATE TABLE config_line (row_id bigserial PRIMARY KEY, server_id bigint NOT NULL REFERENCES server ON DELETE CASCADE,
    valid_from timestamptz NOT NULL, valid_to timestamptz, section_code text, kind text NOT NULL
        CHECK (kind IN ('sshd_config','sudoers','tcp_wrapper','pam_security')), file text NOT NULL,
    line_no int NOT NULL, text text);
CREATE TABLE persistence_item (row_id bigserial PRIMARY KEY, server_id bigint NOT NULL REFERENCES server ON DELETE CASCADE,
    valid_from timestamptz NOT NULL, valid_to timestamptz, section_code text, kind text NOT NULL, path text NOT NULL,
    detail text NOT NULL, attrs jsonb);
CREATE TABLE docker_container (row_id bigserial PRIMARY KEY, server_id bigint NOT NULL REFERENCES server ON DELETE CASCADE,
    valid_from timestamptz NOT NULL, valid_to timestamptz, section_code text, container_id text NOT NULL, name text,
    network_mode text, ips jsonb, port_bindings jsonb);
CREATE TABLE host_item (row_id bigserial PRIMARY KEY, server_id bigint NOT NULL REFERENCES server ON DELETE CASCADE,
    valid_from timestamptz NOT NULL, valid_to timestamptz, section_code text, kind text NOT NULL, name text NOT NULL,
    attrs jsonb);
CREATE TABLE process_seen (row_id bigserial PRIMARY KEY, server_id bigint NOT NULL REFERENCES server ON DELETE CASCADE,
    valid_from timestamptz NOT NULL, valid_to timestamptz, section_code text, exe text NOT NULL, sha256 text,
    "user" text, cmdline text, name text, pkg text, unit text);
CREATE TABLE listen_seen (row_id bigserial PRIMARY KEY, server_id bigint NOT NULL REFERENCES server ON DELETE CASCADE,
    valid_from timestamptz NOT NULL, valid_to timestamptz, section_code text, proto text NOT NULL,
    family text NOT NULL CHECK (family IN ('ip','ip6')), bind_addr inet NOT NULL, port int NOT NULL, v6only boolean,
    exe text, "user" text, process text, unit text, pkg text, sha256 text);
CREATE TABLE flow_seen (row_id bigserial PRIMARY KEY, server_id bigint NOT NULL REFERENCES server ON DELETE CASCADE,
    valid_from timestamptz NOT NULL, valid_to timestamptz, section_code text, proto text, src inet, dst inet,
    dport int, state text, process text, source text CHECK (source IN ('ss','conntrack')),
    direction text CHECK (direction IN ('in','out','unknown')), times_seen int);
CREATE TABLE login_event (row_id bigserial PRIMARY KEY, server_id bigint NOT NULL REFERENCES server ON DELETE CASCADE,
    valid_from timestamptz NOT NULL, valid_to timestamptz, section_code text, "user" text NOT NULL, tty text,
    from_ip inet, login_at timestamptz, logout_at timestamptz, source text CHECK (source IN ('lastlog','last','who')));
CREATE TABLE recent_file (row_id bigserial PRIMARY KEY, server_id bigint NOT NULL REFERENCES server ON DELETE CASCADE,
    valid_from timestamptz NOT NULL, valid_to timestamptz, section_code text, path text NOT NULL, mtime timestamptz,
    owner text, mode text, size bigint);
CREATE TABLE vrrp_vip (row_id bigserial PRIMARY KEY, server_id bigint NOT NULL REFERENCES server ON DELETE CASCADE,
    valid_from timestamptz NOT NULL, valid_to timestamptz, section_code text, vip inet NOT NULL, prefix_len int,
    dev text NOT NULL, instance_name text, virtual_router_id int, state_cfg text, priority int, unicast_peer jsonb,
    held_at_scan boolean, sample_config boolean);

-- Index tầng 3: partial index khoá mở + GiST khoảng hiệu lực (tstzrange thay daterange, D-226).
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['host_kv','package','systemd_unit','local_user','local_group','ssh_key','sudo_rule',
    'pam_rule','cron_entry','config_line','persistence_item','docker_container','host_item','process_seen',
    'listen_seen','flow_seen','login_event','recent_file','vrrp_vip'] LOOP
    EXECUTE format('CREATE INDEX %I ON %I (server_id, section_code) WHERE valid_to IS NULL', t || '_open_idx', t);
    EXECUTE format('CREATE INDEX %I ON %I USING gist (tstzrange(valid_from, valid_to))', t || '_range_idx', t);
  END LOOP;
END $$;
CREATE INDEX vrrp_vip_gist ON vrrp_vip USING gist (vip inet_ops);
CREATE INDEX local_group_members ON local_group USING gin (members);
CREATE INDEX local_user_groups ON local_user USING gin (groups);
CREATE INDEX sudo_rule_principal ON sudo_rule (server_id, principal);
CREATE INDEX cron_entry_owner ON cron_entry (server_id, owner);
CREATE INDEX flow_seen_src ON flow_seen (src);
CREATE INDEX flow_seen_dst ON flow_seen (dst);

-- ===== Đánh giá =====
CREATE TABLE policy_def (
    policy_code text PRIMARY KEY, default_severity text, scope text CHECK (scope IN ('rule','chain','host','listen','exposure')),
    origin_scope text CHECK (origin_scope IN ('all','user')), enabled boolean NOT NULL DEFAULT true,
    policy_set_version text, "group" text CHECK ("group" IN ('exposure','chain_host','ops','anomaly'))
);
CREATE TABLE engine_run (
    run_id bigserial PRIMARY KEY, server_id bigint NOT NULL REFERENCES server ON DELETE CASCADE,
    snapshot_id bigint REFERENCES snapshot ON DELETE SET NULL, ruleset_version_id bigint REFERENCES section_version ON DELETE SET NULL,
    input_hash text, engine_version text, policy_set_version text, ran_at timestamptz NOT NULL DEFAULT now(),
    run_kind text NOT NULL DEFAULT 'engine' CHECK (run_kind IN ('engine','loader')),
    reused_from_run_id bigint, skipped jsonb, evaluated_policies text[], issues jsonb,
    config_version_id bigint REFERENCES risk_config_version
);
CREATE INDEX engine_run_server_idx ON engine_run (server_id, ran_at DESC);
CREATE TABLE finding (
    run_id bigint NOT NULL REFERENCES engine_run ON DELETE CASCADE, finding_key text NOT NULL,
    policy_code text NOT NULL, severity text, confidence text CHECK (confidence IN ('full','partial')),
    subject jsonb, message text, evidence jsonb, rule_id bigint, "primary" boolean, primary_key text,
    PRIMARY KEY (run_id, finding_key)
);
CREATE TABLE finding_state (
    server_id bigint NOT NULL REFERENCES server ON DELETE CASCADE, finding_key text NOT NULL, policy_code text NOT NULL,
    status text NOT NULL CHECK (status IN ('new','open','resolved','reopened','closed')),
    first_seen timestamptz NOT NULL, last_seen timestamptz NOT NULL, resolved_at timestamptz,
    reopen_count int NOT NULL DEFAULT 0, last_severity text, last_message text, last_run_id bigint,
    close_reason text, closed_at timestamptz, PRIMARY KEY (server_id, finding_key)
);
CREATE INDEX finding_state_status_idx ON finding_state (status, last_severity);
CREATE INDEX finding_state_seen_idx ON finding_state (last_seen);
CREATE TABLE edge (
    run_id bigint NOT NULL REFERENCES engine_run ON DELETE CASCADE, edge_key text NOT NULL,
    kind text CHECK (kind IN ('input','publish')), family text, src cidr[], src_neg boolean, in_if text, dst cidr[],
    proto text, dport int4multirange, publish_target jsonb,
    effectiveness text CHECK (effectiveness IN ('effective','partial','uncertain')), blocked_by jsonb, rule jsonb,
    path jsonb, origin_tag text, PRIMARY KEY (run_id, edge_key)
);
-- cidr[] không có GiST trong lõi PostgreSQL: dùng GIN array_ops (D-226).
CREATE INDEX edge_src_gin ON edge USING gin (src);
CREATE TABLE edge_state (
    server_id bigint NOT NULL REFERENCES server ON DELETE CASCADE, edge_key text NOT NULL,
    status text NOT NULL CHECK (status IN ('new','open','resolved','reopened','closed')),
    first_seen timestamptz NOT NULL, last_seen timestamptz NOT NULL, resolved_at timestamptz, closed_at timestamptz,
    close_reason text, reopen_count int NOT NULL DEFAULT 0, last_run_id bigint, PRIMARY KEY (server_id, edge_key)
);
CREATE INDEX edge_state_status_idx ON edge_state (server_id, status);

-- ===== Hàng đợi và vận hành =====
CREATE TABLE eval_queue (
    queue_id bigserial PRIMARY KEY, server_id bigint NOT NULL REFERENCES server ON DELETE CASCADE,
    snapshot_id bigint NOT NULL REFERENCES snapshot ON DELETE CASCADE, batch_id text REFERENCES ingest_batch,
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','running','done','failed')),
    attempts int NOT NULL DEFAULT 0, next_attempt_at timestamptz, claimed_at timestamptz, claimed_by text,
    error_kind text, error text, enqueued_at timestamptz NOT NULL DEFAULT now(), started_at timestamptz,
    finished_at timestamptz, config_version_id bigint REFERENCES risk_config_version,
    scope text NOT NULL DEFAULT 'normal' CHECK (scope IN ('normal','reanalyze')), force boolean NOT NULL DEFAULT false
);
CREATE INDEX eval_queue_status_idx ON eval_queue (status, enqueued_at);
CREATE INDEX eval_queue_server_idx ON eval_queue (server_id, status);
CREATE INDEX eval_queue_batch_idx ON eval_queue (batch_id, status);
CREATE TABLE ops_event (
    event_id bigserial PRIMARY KEY, kind text NOT NULL, severity text NOT NULL CHECK (severity IN ('info','warning','error')),
    server_id bigint REFERENCES server ON DELETE CASCADE, snapshot_id bigint REFERENCES snapshot ON DELETE SET NULL,
    batch_id text, payload jsonb, created_at timestamptz NOT NULL DEFAULT now(), acknowledged_at timestamptz,
    acknowledged_by text
);
CREATE INDEX ops_event_kind_idx ON ops_event (kind, created_at DESC);
CREATE TABLE ops_setting (key text PRIMARY KEY, value jsonb, updated_at timestamptz NOT NULL DEFAULT now(), updated_by text);

-- ===== Ảnh đợt =====
CREATE TABLE batch_server_summary (
    batch_id text NOT NULL REFERENCES ingest_batch ON DELETE CASCADE, server_id bigint NOT NULL REFERENCES server ON DELETE CASCADE,
    snapshot_status text, collected_at timestamptz, open_by_severity jsonb, open_edges int,
    config_version_id bigint REFERENCES risk_config_version, host_score int,
    host_band text CHECK (host_band IN ('low','medium','high','critical')), PRIMARY KEY (batch_id, server_id)
);
CREATE TABLE batch_open_finding (
    batch_id text NOT NULL REFERENCES ingest_batch ON DELETE CASCADE, server_id bigint NOT NULL REFERENCES server ON DELETE CASCADE,
    finding_key text NOT NULL, policy_code text, severity text, status text, last_run_id bigint,
    PRIMARY KEY (batch_id, server_id, finding_key)
);
CREATE TABLE batch_open_edge (
    batch_id text NOT NULL REFERENCES ingest_batch ON DELETE CASCADE, server_id bigint NOT NULL REFERENCES server ON DELETE CASCADE,
    edge_key text NOT NULL, last_run_id bigint, PRIMARY KEY (batch_id, server_id, edge_key)
);

-- ===== Tham chiếu và Web còn lại =====
CREATE TABLE asset_service (
    ip inet PRIMARY KEY, service_code text, service_name text, purpose text, source text,
    loaded_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX asset_service_gist ON asset_service USING gist (ip inet_ops);
CREATE TABLE finding_exception (
    exception_id bigserial PRIMARY KEY, server_id bigint NOT NULL REFERENCES server ON DELETE CASCADE, finding_key text NOT NULL,
    policy_code text, reason text NOT NULL, created_by bigint REFERENCES web_user, created_at timestamptz NOT NULL DEFAULT now(),
    valid_from_batch text REFERENCES ingest_batch, expires_at date NOT NULL, revoked_at timestamptz,
    revoked_by bigint REFERENCES web_user,
    CONSTRAINT exception_max_2y CHECK (expires_at <= (created_at AT TIME ZONE 'UTC')::date + 731)
);
CREATE INDEX finding_exception_open ON finding_exception (server_id, finding_key) WHERE revoked_at IS NULL;
CREATE TABLE host_reanalysis (
    reanalysis_id bigserial PRIMARY KEY, server_id bigint NOT NULL REFERENCES server ON DELETE CASCADE,
    batch_id text NOT NULL REFERENCES ingest_batch, snapshot_id bigint NOT NULL REFERENCES snapshot ON DELETE CASCADE,
    requested_at timestamptz NOT NULL DEFAULT now(), requested_by bigint REFERENCES web_user,
    config_version_id bigint REFERENCES risk_config_version, finished_at timestamptz
);
CREATE INDEX host_reanalysis_idx ON host_reanalysis (batch_id, server_id);
CREATE TABLE graph_layout (
    batch_id text NOT NULL REFERENCES ingest_batch ON DELETE CASCADE, node_id text NOT NULL, x real, y real,
    cluster text, computed_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY (batch_id, node_id)
);

CREATE VIEW server_current AS
SELECT s.*, (SELECT sn.snapshot_id FROM snapshot sn WHERE sn.server_id = s.server_id ORDER BY sn.collected_at DESC LIMIT 1) AS snapshot_id,
       (SELECT r.run_id FROM engine_run r WHERE r.server_id = s.server_id ORDER BY r.ran_at DESC LIMIT 1) AS run_id
FROM server s;
