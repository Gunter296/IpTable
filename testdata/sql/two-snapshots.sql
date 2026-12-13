-- Fixture test Engine DbInputAdapter (D-231): một server, hai snapshot; cổng 22 mở ở snapshot 1, đóng ở snapshot 2.
INSERT INTO server(server_id, ip, dcim_name, manager, os_name, os_version, kernel_release, arch)
VALUES (1, '10.9.0.50', 'two-snap', 'team-test', 'CentOS Linux', '7 (Core)', '3.10.0', 'x86_64');
INSERT INTO snapshot_manifest(manifest_id, server_id, manifest_hash) VALUES (1, 1, 'm1'), (2, 1, 'm2');
INSERT INTO snapshot(snapshot_id, server_id, manifest_id, collected_at, status, capture_quality) VALUES
 (1, 1, 1, '2026-11-11T02:00:00Z', 'ok', 'complete'),
 (2, 1, 2, '2026-11-11T03:00:00Z', 'ok', 'complete'),
 (3, 1, NULL, '2026-11-11T04:00:00Z', 'collection_failed', NULL);
INSERT INTO section_version(version_id, server_id, section_code, content_hash, parser_version) VALUES
 (10, 1, 'IPTABLES_SAVE', 'h-ipt', '0.3.0'), (11, 1, 'NET_INTERFACES', 'h-if', '0.3.0');
INSERT INTO manifest_section(manifest_id, section_code, status, version_id) VALUES
 (1, 'IPTABLES_SAVE', 'ok', 10), (1, 'NET_INTERFACES', 'ok', 11), (1, 'LISTENING_SOCKETS', 'ok', NULL),
 (1, 'IP6TABLES_SAVE', 'absent', NULL), (1, 'SYSCTL', 'ok', NULL),
 (2, 'IPTABLES_SAVE', 'ok', 10), (2, 'NET_INTERFACES', 'ok', 11), (2, 'LISTENING_SOCKETS', 'ok', NULL),
 (2, 'IP6TABLES_SAVE', 'absent', NULL), (2, 'SYSCTL', 'ok', NULL);
INSERT INTO snapshot_ruleset(snapshot_id, ord, section_code, origin, source, capture_quality) VALUES
 (1, 0, 'IPTABLES_SAVE', 'runtime', '{"backend":"iptables-legacy","tool_version":"1.4.21","origin":"runtime","section_code":"IPTABLES_SAVE","family_scope":"ipv4"}',
  '{"status":"complete","expected_rules":1,"captured_rules":1,"note":null}'),
 (2, 0, 'IPTABLES_SAVE', 'runtime', '{"backend":"iptables-legacy","tool_version":"1.4.21","origin":"runtime","section_code":"IPTABLES_SAVE","family_scope":"ipv4"}',
  '{"status":"complete","expected_rules":1,"captured_rules":1,"note":null}');
INSERT INTO fw_chain(chain_id, version_id, source_origin, family, table_name, chain_name, builtin, hook, priority, policy, origin_tag)
VALUES (100, 10, 'runtime', 'ip', 'filter', 'INPUT', true, 'input', 0, 'drop', 'user');
INSERT INTO fw_rule(chain_id, version_id, position, raw, fingerprint, occurrence, origin_tag, verdict_kind, verdict_options, match,
                    unmodeled_matches, match_precision, effective_match, warnings)
VALUES (100, 10, 1, '-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT', 'aaaaaaaaaaaaaaaa', 1, 'user', 'accept', '{}',
        '{"src":null,"dst":null,"proto":"tcp","dport":[[22,22]],"sport":null,"unmodeled_matches":[]}', '{}', 'exact', 'normal', '[]');
INSERT INTO net_interface(version_id, name, state, kind, addrs) VALUES
 (11, 'eth0', 'up', NULL, '[{"family":"ip","cidr":"10.9.0.50/24","scope":"global"}]');
INSERT INTO listen_seen(server_id, valid_from, valid_to, section_code, proto, family, bind_addr, port, exe, "user") VALUES
 (1, '2026-11-11T02:00:00Z', '2026-11-11T03:00:00Z', 'LISTENING_SOCKETS', 'tcp', 'ip', '0.0.0.0', 22, '/usr/sbin/sshd', 'root'),
 (1, '2026-11-11T03:00:00Z', NULL, 'LISTENING_SOCKETS', 'tcp', 'ip', '0.0.0.0', 80, '/usr/sbin/nginx', 'root');
INSERT INTO host_kv(server_id, valid_from, section_code, key, value) VALUES
 (1, '2026-11-11T02:00:00Z', 'SYSCTL', 'net.ipv4.ip_forward', '1');
INSERT INTO capture_check(snapshot_id, family, table_name, expected_rules, captured_rules) VALUES (1, 'ip', 'filter', 1, 1);
