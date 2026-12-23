#!/usr/bin/env python3
"""Sinh testdata/sql/web-seed.sql (fixture tự dựng cho test Web, D-237) từ testdata/golden/*.result.json.

Chạy sau samples.sql. Không chứa dữ liệu thật. Dùng: python3 tools/make_web_seed.py > testdata/sql/web-seed.sql
"""
import json
import os

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
SERVERS = {"10.9.0.12": 1, "10.9.0.13": 2, "10.9.0.14": 3, "10.9.0.11": 4}
W = {"critical": 20, "high": 10, "medium": 6, "low": 2, "info": 1}
out = []


def q(v):
    """Trích dẫn literal SQL."""
    if v is None:
        return "NULL"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return str(v)
    return "'" + str(v).replace("'", "''") + "'"


def j(v):
    """JSON literal."""
    return q(json.dumps(v, ensure_ascii=False)) + "::jsonb"


def emit(s):
    out.append(s)


gold = {ip: json.load(open(f"{ROOT}/testdata/golden/{ip}.result.json")) for ip in SERVERS}

emit("-- Sinh bởi tools/make_web_seed.py (D-237). Chạy sau samples.sql.")
emit("UPDATE server SET extra = jsonb_build_object('labels', jsonb_build_array('prod', CASE WHEN server_id IN (1,4) THEN 'web' ELSE 'infra' END));")
emit("INSERT INTO risk_config_version(version,status,content,content_sha256,created_by,activated_at) VALUES (1,'active',"
     + j({"version": "1.0", "sensitive_ports": {"tcp": [[22, 22], [3306, 3306]]},
          "policies": {"PUB-MGMT": {"severity": "critical"}},
          "scoring": {"weights": {"Critical": 20, "High": 10, "Medium": 6, "Low": 2, "Info": 1},
                      "bands": {"medium_min": 20, "high_min": 40, "critical_min": 70}}})
     + ",repeat('0',64),'seed',now()) ON CONFLICT (version) DO UPDATE SET status=EXCLUDED.status, content=EXCLUDED.content,"
     " content_sha256=EXCLUDED.content_sha256, created_by=EXCLUDED.created_by, activated_at=EXCLUDED.activated_at;")  # web đã tự tạo v1 khi khởi động (D-259)
for code, grp, sev in [("PUB-MGMT", "exposure", "critical"), ("PUB-SVC", "exposure", "medium"),
                       ("NO-FINAL-DROP", "chain_host", "high"), ("DUPLICATE", "anomaly", "low"),
                       ("SHADOWED", "anomaly", "low"), ("CAPTURE-INCOMPLETE", "ops", "info")]:
    emit(f"INSERT INTO policy_def(policy_code,default_severity,\"group\") VALUES ({q(code)},{q(sev)},{q(grp)}) ON CONFLICT (policy_code) DO UPDATE SET default_severity=EXCLUDED.default_severity, \"group\"=EXCLUDED.\"group\";")  # migration 0007 đã điền nhóm (D-278)

# Đợt
emit("INSERT INTO ingest_batch(batch_id,status,submitted_at,started_at,completed_at,finished_at,source_kind,files_total,loaded) VALUES "
     "('B-20261124','completed','2026-11-24 00:00+00','2026-11-24 00:01+00','2026-11-24 01:00+00','2026-11-24 01:00+00','web',2,2),"
     "('B-20261201','completed','2026-12-01 00:00+00','2026-12-01 00:01+00','2026-12-01 01:00+00','2026-12-01 01:00+00','web',4,4),"
     "('B-20261208','completed','2026-12-08 00:00+00','2026-12-08 00:01+00','2026-12-08 01:00+00','2026-12-08 01:00+00','web',3,3);")
emit("INSERT INTO ingest_batch(batch_id,status,submitted_at,source_kind,files_total) VALUES ('B-20261209','processing','2026-12-09 00:00+00','web',1);")

# Snapshot đợt 12-01 (5..8) và 12-08 (9..11)
snaps = {5: (1, "B-20261201", 1, "complete"), 6: (2, "B-20261201", 2, "complete"), 7: (3, "B-20261201", 3, "complete"),
         8: (4, "B-20261201", 4, "complete"), 9: (2, "B-20261208", 2, "incomplete"), 10: (3, "B-20261208", 3, "complete"),
         11: (4, "B-20261208", 4, "complete")}
for sid, (srv, batch, base, cq) in snaps.items():
    when = "2026-12-01 00:10+00" if batch == "B-20261201" else "2026-12-08 00:10+00"
    emit(f"INSERT INTO snapshot_manifest(manifest_id,server_id,manifest_hash) VALUES ({sid},{srv},'seed-{sid}');")
    emit(f"INSERT INTO snapshot(snapshot_id,server_id,manifest_id,collected_at,status,capture_quality,file_complete,batch_id) VALUES "
         f"({sid},{srv},{sid},'{when}','ok','{cq}',true,'{batch}');")
    emit(f"INSERT INTO manifest_section(manifest_id,section_code,status,version_id) SELECT {sid},section_code,status,version_id "
         f"FROM manifest_section WHERE manifest_id={base};")
    emit(f"INSERT INTO snapshot_ruleset(snapshot_id,ord,section_code,origin,source,capture_quality,sets_section) "
         f"SELECT {sid},ord,section_code,origin,source,capture_quality,sets_section FROM snapshot_ruleset WHERE snapshot_id={base};")
emit("SELECT setval('snapshot_snapshot_id_seq', 11); SELECT setval('snapshot_manifest_manifest_id_seq', 11);")

# Phiên bản ruleset mới cho web-a ở đợt 12-08 (version 13): đổi vị trí, thêm rule 8443, bỏ rule SSH 203.0.113.7
emit("INSERT INTO section_version(version_id,server_id,section_code,content_hash,parser_version) VALUES (13,4,'IPTABLES_SAVE','seed-13','0.3.0');")
emit("INSERT INTO fw_chain(chain_id,version_id,source_origin,family,table_name,chain_name,builtin,hook,priority,policy,origin_tag) VALUES "
     "(24,13,'runtime','ip','filter','INPUT',true,'input',0,'accept','user'),"
     "(25,13,'runtime','ip','filter','FORWARD',true,'forward',0,'drop','user'),"
     "(26,13,'runtime','ip','filter','USER-IN',false,NULL,NULL,NULL,'user');")
rules13 = [(27, 24, 1, "f5542acfd90c0ab4", "-A INPUT -i lo -j ACCEPT", "accept", None, None),
           (28, 24, 2, "133a0deb88375531", "-A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT", "accept", None, None),
           (29, 24, 3, "3c7c39b321241704", "-A INPUT -s 10.20.30.0/26 -j DROP", "drop", None, "{10.20.30.0/26}"),
           (30, 24, 4, "0e5771df8393f6a0", "-A INPUT -s 10.20.30.0/24 -p tcp -m tcp --dport 3306 -j ACCEPT", "accept", "{[3306,3307)}", "{10.20.30.0/24}"),
           (31, 24, 5, "5eed00000000a001", "-A INPUT -p tcp -m tcp --dport 8443 -j ACCEPT", "accept", "{[8443,8444)}", None),
           (32, 24, 6, "a3d3b56a26b1943e", "-A INPUT -j USER-IN", "jump", None, None),
           (33, 26, 1, "f868855987696d5b", "-A USER-IN -s 192.0.2.0/24 -p tcp -m tcp --dport 6379 -j ACCEPT", "accept", "{[6379,6380)}", "{192.0.2.0/24}"),
           (34, 26, 2, "f868855987696d5b", "-A USER-IN -s 192.0.2.0/24 -p tcp -m tcp --dport 6379 -j ACCEPT", "accept", "{[6379,6380)}", "{192.0.2.0/24}")]
for rid, cid, pos, fp, raw, vk, dport, src in rules13:
    occ = 2 if rid == 34 else 1
    tgt = "'USER-IN'" if vk == "jump" else "NULL"
    proto = "'tcp'" if dport else "NULL"
    emit(f"INSERT INTO fw_rule(rule_id,chain_id,version_id,position,raw,fingerprint,occurrence,origin_tag,verdict_kind,verdict_target,"
         f"proto,src,dport) VALUES ({rid},{cid},13,{pos},{q(raw)},{q(fp)},{occ},'user',{q(vk)},{tgt},{proto},{q(src)},{q(dport)});")
emit("UPDATE manifest_section SET version_id=13 WHERE manifest_id=11 AND section_code='IPTABLES_SAVE';")
emit("SELECT setval('fw_rule_rule_id_seq', 40); SELECT setval('fw_chain_chain_id_seq', 30); SELECT setval('section_version_version_id_seq', 20);")
# Mục tiêu jump cho chain USER-IN ở version 10 (rule 23 trỏ USER-IN) để tính chain không tới được
emit("UPDATE fw_rule SET verdict_target='USER-IN' WHERE rule_id=23;")
emit("UPDATE fw_rule SET verdict_target='CH-A' WHERE version_id=7 AND chain_id=10 AND verdict_kind='jump';")
# Hoạt động rule (counter)
for sid_srv, key, pk in [(4, "ip|filter|INPUT|714b3a677aba3189|1", 1200), (4, "ip|filter|INPUT|0e5771df8393f6a0|1", 0),
                         (4, "ip|filter|INPUT|5eed00000000a001|1", 7), (4, "ip|filter|INPUT|133a0deb88375531|1", 99999)]:
    emit(f"INSERT INTO fw_rule_activity(server_id,rule_key,state,state_since,last_pkts,valid_from) VALUES ({sid_srv},{q(key)},"
         f"{q('hit' if pk else 'zero')},'2026-12-01 00:10+00',{pk},'2026-12-01 00:10+00');")

# Findings
runs = {5: (1, "B-20261201"), 6: (2, "B-20261201"), 7: (3, "B-20261201"), 8: (4, "B-20261201"),
        9: (2, "B-20261208"), 10: (3, "B-20261208"), 11: (4, "B-20261208")}
ip_of = {v: k for k, v in SERVERS.items()}


def findings_for(srv, batch):
    """Danh sách finding (dict golden) cho server ở đợt, có chỉnh cho web-a và SHADOWED."""
    fs = [dict(f) for f in gold[ip_of[srv]]["findings"]]
    if srv == 4:
        shadow = {"finding_key": "5ad0000000000000000a0001", "policy_code": "SHADOWED", "severity": "low", "confidence": "full",
                  "message": "Rule bị rule trước che", "primary": True, "primary_key": None,
                  "subject": {"scope": "rule", "rule": {"family": "ip", "table": "filter", "chain": "INPUT", "fingerprint": "0e5771df8393f6a0",
                                                        "occurrence": 1, "position": 4, "raw": "-A INPUT -s 10.20.30.0/24 -p tcp -m tcp --dport 3306 -j ACCEPT"}},
                  "evidence": [{"kind": "related_rule", "role": "primary_cover", "detail": "bị che bởi DROP",
                                "rule": {"family": "ip", "table": "filter", "chain": "INPUT", "fingerprint": "3c7c39b321241704", "occurrence": 1,
                                         "position": 3, "raw": "-A INPUT -s 10.20.30.0/26 -j DROP"}}]}
        fs.append(shadow)
        if batch == "B-20261208":
            fs = [f for f in fs if not (f["policy_code"] == "PUB-MGMT" and f["subject"]["rule"]["fingerprint"] == "714b3a677aba3189")]
            fs.append({"finding_key": "5ec00000000000000000a002", "policy_code": "PUB-SVC", "severity": "medium", "confidence": "full",
                       "message": "Port dịch vụ mở cho mọi nguồn", "primary": True, "primary_key": None,
                       "subject": {"scope": "rule", "rule": {"family": "ip", "table": "filter", "chain": "INPUT", "fingerprint": "5eed00000000a001",
                                                             "occurrence": 1, "position": 5, "raw": "-A INPUT -p tcp -m tcp --dport 8443 -j ACCEPT"}},
                       "evidence": [{"kind": "listen_socket", "detail": "tcp/8443 nginx", "data": {"value": 1, "limit": 1}}]})
    return fs


score = {}
for rid, (srv, batch) in runs.items():
    sid = rid; rid = sid - 4
    emit(f"INSERT INTO engine_run(run_id,server_id,snapshot_id,input_hash,engine_version,policy_set_version,config_version_id) VALUES "
         f"({rid},{srv},{sid},'seed-{rid}','seed','seed',1);")
    sev_count = {k: 0 for k in W}
    for f in findings_for(srv, batch):
        sev_count[f["severity"]] += 1
        rule_id = "NULL"
        emit("INSERT INTO finding(run_id,finding_key,policy_code,severity,confidence,subject,message,evidence,\"primary\",primary_key) VALUES "
             f"({rid},{q(f['finding_key'])},{q(f['policy_code'])},{q(f['severity'])},{q(f['confidence'])},{j(f['subject'])},{q(f['message'])},"
             f"{j(f['evidence'])},{q(f['primary'])},{q(f['primary_key'])});")
        emit(f"INSERT INTO batch_open_finding(batch_id,server_id,finding_key,policy_code,severity,status,last_run_id) VALUES "
             f"({q(batch)},{srv},{q(f['finding_key'])},{q(f['policy_code'])},{q(f['severity'])},'open',{rid});")
    score[(batch, srv)] = (sev_count, sum(W[k] * v for k, v in sev_count.items()), rid)
    for e in gold[ip_of[srv]]["edges"]:
        src = "{" + ",".join(e["src"]) + "}" if e["src"] else None
        dport = "{" + ",".join(f"[{a},{b+1})" for a, b in e["dport"]) + "}" if e["dport"] else None
        emit("INSERT INTO edge(run_id,edge_key,kind,family,src,src_neg,proto,dport,effectiveness,blocked_by,rule,path,origin_tag) VALUES "
             f"({rid},{q(e['edge_key'])},{q(e['kind'])},{q(e['family'])},{q(src)},{q(e['src_neg'])},{q(e['proto'])},{q(dport)},"
             f"{q(e['effectiveness'])},{j(e['blocked_by'])},{j(e['rule'])},{j(e['path'])},{q(e['origin_tag'])});")
        emit(f"INSERT INTO batch_open_edge(batch_id,server_id,edge_key,last_run_id) VALUES ({q(batch)},{srv},{q(e['edge_key'])},{rid});")
    # Cạnh giữa các host (tự dựng): host 2 nhận tcp/3306 từ web-a; host 3 nhận tcp/443 từ app-b
    extra = {2: ("10.9.0.11/32", 3306, "effective"), 3: ("10.9.0.12/32", 443, "partial")}
    if srv in extra:
        s, p, eff = extra[srv]
        emit("INSERT INTO edge(run_id,edge_key,kind,family,src,src_neg,proto,dport,effectiveness,blocked_by,rule,path,origin_tag) VALUES "
             f"({rid},'seed-host-edge-{srv}','input','ip','{{{s}}}',false,'tcp','{{[{p},{p+1})}}','{eff}','[]'::jsonb,"
             f"{j({'family':'ip','table':'filter','chain':'INPUT','fingerprint':'seedhostedge0000'+str(srv),'occurrence':1,'position':1,'raw':'-A INPUT -s '+s+' -j ACCEPT'})},'[]'::jsonb,'user');")
        emit(f"INSERT INTO batch_open_edge(batch_id,server_id,edge_key,last_run_id) VALUES ({q(batch)},{srv},'seed-host-edge-{srv}',{rid});")

# finding_state: trạng thái theo finding_key mỗi server (đợt 12-01 mở lần đầu; web-a PUB-MGMT 714b đã giải quyết ở 12-08)
seen = {}
for rid, (srv, batch) in runs.items():
    for f in findings_for(srv, batch):
        seen.setdefault((srv, f["finding_key"]), []).append((batch, f))
for (srv, key), lst in seen.items():
    f = lst[0][1]
    first = "2026-11-24 01:00+00" if f["policy_code"] == "NO-FINAL-DROP" else "2026-12-01 01:00+00"
    last_batch = lst[-1][0]
    if srv == 4 and last_batch == "B-20261201" and (4, key) in seen and not any(b == "B-20261208" for b, _ in lst):
        st, res = "resolved", "'2026-12-08 01:00+00'"
    else:
        st, res = "open", "NULL"
    emit("INSERT INTO finding_state(server_id,finding_key,policy_code,status,first_seen,last_seen,resolved_at,last_severity,last_message,last_run_id) VALUES "
         f"({srv},{q(key)},{q(f['policy_code'])},{q(st)},'{first}','2026-12-08 01:00+00',{res},{q(f['severity'])},{q(f['message'])},NULL);")
# NO-FINAL-DROP đã mở từ 11-24: batch_open_finding đợt 11-24
for srv in (1, 4):
    for f in gold[ip_of[srv]]["findings"]:
        if f["policy_code"] == "NO-FINAL-DROP":
            emit(f"INSERT INTO batch_open_finding(batch_id,server_id,finding_key,policy_code,severity,status) VALUES ('B-20261124',{srv},{q(f['finding_key'])},'NO-FINAL-DROP','high','open');")
            score[("B-20261124", srv)] = ({"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 0}, 10, None)

# batch_server_summary
for (batch, srv), (cnt, sc, rid) in score.items():
    band = "critical" if sc >= 70 else "high" if sc >= 40 else "medium" if sc >= 20 else "low"
    sn = {"B-20261201": 4 + srv, "B-20261208": {2: 9, 3: 10, 4: 11}.get(srv)}.get(batch)
    cq = "partial" if (batch == "B-20261208" and srv == 2) else "ok"
    emit("INSERT INTO batch_server_summary(batch_id,server_id,snapshot_status,collected_at,open_by_severity,open_edges,config_version_id,host_score,host_band) VALUES "
         f"({q(batch)},{srv},{q(cq)},{q({'B-20261124':'2026-11-24 00:10+00','B-20261201':'2026-12-01 00:10+00','B-20261208':'2026-12-08 00:10+00'}[batch])},"
         f"{j(cnt)},0,1,{sc},{q(band)});")

# Ops: sự kiện, file lỗi
emit("INSERT INTO ops_event(kind,severity,server_id,batch_id,payload,created_at) VALUES "
     "('collection_failed','error',1,'B-20261208','{\"message\":\"Host app-b không có snapshot mới\"}','2026-12-08 01:05+00'),"
     "('inbox_disk_high','warning',NULL,NULL,'{\"message\":\"Ổ inbox dùng 78%\"}','2026-12-08 01:06+00'),"
     "('worker_crashed','info',NULL,NULL,'{\"message\":\"worker load restart\"}','2026-12-07 01:06+00');")
emit("INSERT INTO ingest_file(batch_id,file_name,server_ip,status,fail_reason,error_kind,error,attempts) VALUES "
     "('B-20261208','10.9.0.12.txt','10.9.0.12','failed','parse','permanent','header sai',1),"
     "('B-20261208','10.9.0.13.txt','10.9.0.13','failed','db','transient','timeout',2),"
     "('B-20261208','10.9.0.11.txt','10.9.0.11','loaded',NULL,NULL,NULL,1),"
     "('B-20261208','10.9.0.14.txt','10.9.0.14','queued',NULL,NULL,NULL,0);")
emit("INSERT INTO asset_service(ip,service_code,service_name,purpose,source) VALUES ('10.9.0.11','WEB','Web A','front','seed');")
print("\n".join(out))
