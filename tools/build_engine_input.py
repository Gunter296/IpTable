"""SnapshotDoc (snapshot-doc/1.0, đầu ra parser) -> engine-input/1.1 JSON.

Dùng: python -I tools/build_engine_input.py <snapshot.json> -o <engine-input.json> [--policy config/policy.v1.yaml]
Chỉ đọc file, không chạy lệnh mạng (D-001, D-002). Trường mà parser chưa có để null (D-034).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_POLICY = ROOT / "config" / "policy.v1.yaml"
DEFAULT_SECTIONS = ROOT / "config" / "sections.v1.json"
STATUSES = {"ok", "empty", "not_available", "truncated", "parse_error", "absent"}
SYSCTL_KEYS = {
    "net.ipv4.ip_forward": "ip_forward",
    "net.ipv6.conf.all.forwarding": "ipv6_forward",
    "net.ipv6.conf.all.disable_ipv6": "disable_ipv6",
    "net.bridge.bridge-nf-call-iptables": "bridge_nf_call_iptables",
    "net.bridge.bridge-nf-call-ip6tables": "bridge_nf_call_ip6tables",
}


# Đọc file cấu hình policy YAML thành dict (nội dung JSON, dùng để tính sha256 canonical, D-217).
def load_policy(path: Path) -> dict:
    import yaml
    return json.loads(json.dumps(yaml.safe_load(Path(path).read_text(encoding="utf-8"))))


# SHA-256 hex của canonical JSON (khoá sắp theo byte, không khoảng trắng) — khớp canon.Marshal của Engine.
def canonical_sha256(body: dict) -> str:
    text = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# Trạng thái section theo mã, chuẩn hoá về tập cho phép.
def section_statuses(doc: dict, known: set[str]) -> dict[str, str]:
    out = {}
    for s in doc.get("sections", []):
        status = s.get("status")
        if s.get("code") in known and status != "absent":
            out[s["code"]] = status if status in STATUSES else "parse_error"
    return out


# Thêm khoá logic RULESET_RUNTIME_ip/ip6 theo section nguồn của ruleset runtime (spec mục 8).
def add_runtime_keys(status: dict[str, str], rulesets: list[dict], doc_statuses: dict[str, str]) -> None:
    for key, scopes in (("RULESET_RUNTIME_ip", ("ipv4", "both")), ("RULESET_RUNTIME_ip6", ("ipv6", "both"))):
        for rs in rulesets:
            src = rs["source"]
            if src["origin"] == "runtime" and src.get("family_scope", "ipv4") in scopes:
                status[key] = doc_statuses.get(src["section_code"], "ok")
                break


# Phân loại ruleset theo origin.
def split_rulesets(doc: dict) -> tuple[list[dict], list[dict]]:
    runtime = [r for r in doc.get("rulesets", []) if r["source"]["origin"] == "runtime"]
    persistent = [r for r in doc.get("rulesets", []) if r["source"]["origin"] == "persistent"]
    return runtime, persistent


# Số nguyên hoặc None.
def to_int(v) -> int | None:
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return None


# Gom khoá sysctl từ record host_kv của SYSCTL và FORWARDING (khoá thiếu -> None, D-146).
def build_sysctl(records: dict) -> dict:
    out = {name: None for name in SYSCTL_KEYS.values()}
    for code in ("SYSCTL", "FORWARDING"):
        for r in records.get(code) or []:
            name = SYSCTL_KEYS.get(str(r.get("key", "")).strip())
            if name:
                out[name] = to_int(r.get("value"))
    return out


# Family của socket: dùng trường của parser, nếu không có thì suy từ bind addr.
def listen_family(rec: dict) -> str:
    if rec.get("family") in ("ip", "ip6"):
        return rec["family"]
    return "ip6" if ":" in str(rec.get("bind_addr", "")) else "ip"


# Danh sách socket nghe (chỉ tcp/udp).
def build_listens(records: dict) -> list[dict]:
    out = []
    for r in records.get("LISTENING_SOCKETS") or []:
        proto = str(r.get("proto", "")).rstrip("6")
        if proto not in ("tcp", "udp"):
            continue
        bind = "::" if r.get("bind_addr") == "[::]" else r.get("bind_addr")
        out.append({"proto": proto, "family": listen_family(r), "bind_addr": bind, "port": r["port"],
                    "v6only": r.get("v6only"), "exe": r.get("exe"), "user": r.get("user")})
    return out


# Interface và địa chỉ.
def build_interfaces(records: dict) -> list[dict]:
    return [{"name": i["name"], "state": i.get("state"), "kind": i.get("kind"),
             "addrs": [{"family": a["family"], "cidr": a["cidr"], "scope": a.get("scope")} for a in i.get("addrs") or []]}
            for i in records.get("NET_INTERFACES") or []]


# Route unicast; default route (0.0.0.0/0, ::/0, default) -> dst null.
def build_routes(records: dict) -> list[dict]:
    out = []
    for r in records.get("ROUTES") or []:
        if r.get("type") not in (None, "unicast"):
            continue
        dst = r.get("dst")
        out.append({"family": r["family"], "table": r.get("table") or "main",
                    "dst": None if dst in (None, "default", "0.0.0.0/0", "::/0") else dst,
                    "gateway": r.get("gateway"), "dev": r.get("dev"), "proto": r.get("proto"), "scope": r.get("scope")})
    return out


# Cổng publish của container từ port_bindings (DI|…).
def build_docker_publish(records: dict) -> list[dict]:
    out = []
    docker = records.get("DOCKER_INSPECT") or {}
    for c in docker.get("containers", []) if isinstance(docker, dict) else []:
        ip = next((x["cidr"].split("/")[0] for x in c.get("ips") or [] if x.get("cidr")), None)
        for key, binds in (c.get("port_bindings") or {}).items():
            cport, _, proto = key.partition("/")
            for b in binds or []:
                out.append({"container_id": c["container_id"], "container_name": str(c.get("name", "")).lstrip("/"),
                            "host_ip": b.get("HostIp") or None, "host_port": to_int(b.get("HostPort")),
                            "proto": proto or "tcp", "container_ip": ip, "container_port": to_int(cport)})
    return out


# Process (chỉ exe và user, không pid/cmdline).
def build_processes(records: dict) -> list[dict]:
    return [{"exe": p["exe"], "user": p.get("user")} for p in records.get("PROCESSES") or [] if p.get("exe")]


# Các `ip rule` của POLICY_ROUTING; selector = from/to/fwmark/iif nối bằng khoảng trắng (cùng quy ước Engine, D-231).
def build_ip_rules(records: dict) -> list[dict]:
    data = records.get("POLICY_ROUTING") or {}
    out = []
    for r in data.get("ip_rules", []) if isinstance(data, dict) else []:
        parts = [f"{k} {r[k]}" for k in ("from", "to", "fwmark", "iif") if r.get(k)]
        out.append({"family": r["family"], "priority": r.get("priority") or 0,
                    "selector": " ".join(parts) or None, "table": r.get("table")})
    return out


# Dựng khối context.
def build_context(doc: dict) -> dict:
    rec = doc.get("records") or {}
    return {"interfaces": build_interfaces(rec), "routes": build_routes(rec), "ip_rules": build_ip_rules(rec),
            "listens": build_listens(rec), "sysctl": build_sysctl(rec), "docker_publish": build_docker_publish(rec),
            "capture": [{"family": c["family"], "table": c["table"], "expected_rules": c.get("expected_rules"),
                         "captured_rules": c.get("captured_rules")} for c in doc.get("capture") or []],
            "processes": build_processes(rec)}


# Dựng engine-input/1.1 từ SnapshotDoc; sections là nội dung config/sections.v1.json.
def build(doc: dict, sections: dict, policy_body: dict | None = None) -> dict:
    known = {s["code"] for s in sections["sections"]}
    statuses = section_statuses(doc, known)
    runtime, persistent = split_rulesets(doc)
    status = dict(statuses)
    add_runtime_keys(status, runtime, statuses)
    meta = doc["meta"]
    body = policy_body if policy_body is not None else {"version": "1.0"}
    return {
        "schema_version": "engine-input/1.1",
        "server": {k: meta.get(k) for k in ("dcim_name", "manager", "os_name", "os_version", "kernel_release", "arch")}
                  | {"ip": meta["server_ip"]},
        "snapshot": {"snapshot_id": None, "collected_at": meta.get("collected_at"), "ruleset_version_id": None},
        "policy_config": {"version": body.get("version", "1.0"), "sha256": canonical_sha256(body), "body": body},
        "section_status": status, "rulesets": runtime, "persistent_rulesets": persistent,
        "context": build_context(doc), "derived": {"k8s_node_ranges": None},
    }


# Điểm vào CLI.
def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="build_engine_input")
    ap.add_argument("snapshot", type=Path)
    ap.add_argument("-o", "--out", type=Path, required=True)
    ap.add_argument("--policy", type=Path, default=DEFAULT_POLICY)
    ap.add_argument("--sections", type=Path, default=DEFAULT_SECTIONS)
    a = ap.parse_args(argv)
    doc = json.loads(a.snapshot.read_text(encoding="utf-8"))
    sections = json.loads(a.sections.read_text(encoding="utf-8"))
    out = build(doc, sections, load_policy(a.policy))
    a.out.write_text(json.dumps(out, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
