"""Tier2Writer: ghi section_version và dòng tầng 2 khi hash section đổi (spec Loader 6 bước 7, D-052)."""
from __future__ import annotations

import psycopg

from . import tier2_rows as rows
from .repo import bulk_copy

_NETWORK_COLS = {
    "net_interface": ("version_id", "name", "state", "kind", "addrs", "mac", "master", "mtu"),
    "route": ("version_id", "family", "table_name", "type", "dst", "gateway", "dev", "metric", "scope", "src", "proto"),
    "ip_rule": ("version_id", "family", "priority", "from_cidr", "to_cidr", "fwmark", "iif", "table_name"),
}
_NFT_SECTIONS = ("NFTABLES_JSON", "NF_TABLES_CONTAINER")


class Tier2Writer:
    """Ghi tầng 2 cho một snapshot; trả `section_code -> version_id` (chỉ section ok/empty)."""

    # Ghi mọi section tầng 2 usable; dùng lại version khi hash + parser_version trùng.
    def write(self, conn: psycopg.Connection, doc, server_id: int) -> dict[str, int]:
        versions: dict[str, int] = {}
        for sec in doc.sections:
            if sec.tier != "tier2" or sec.status not in ("ok", "empty") or sec.content_hash is None:
                continue
            existing = self._latest(conn, server_id, sec.code)
            if existing and existing[1] == sec.content_hash and existing[2] == doc.parser_version:
                versions[sec.code] = existing[0]
                continue
            vid = self._new_version(conn, server_id, sec.code, sec.content_hash, doc.parser_version)
            self._write_rows(conn, doc, sec.code, vid)
            versions[sec.code] = vid
        return versions

    # Version gần nhất của (server, section): (version_id, content_hash, parser_version) hoặc None.
    @staticmethod
    def _latest(conn, server_id: int, code: str):
        return conn.execute("SELECT version_id, content_hash, parser_version FROM section_version "
                            "WHERE server_id = %s AND section_code = %s ORDER BY version_id DESC LIMIT 1",
                            (server_id, code)).fetchone()

    # Tạo section_version mới.
    @staticmethod
    def _new_version(conn, server_id: int, code: str, content_hash: str, parser_version: str) -> int:
        return conn.execute("INSERT INTO section_version(server_id, section_code, content_hash, parser_version) "
                            "VALUES (%s, %s, %s, %s) RETURNING version_id",
                            (server_id, code, content_hash, parser_version)).fetchone()[0]

    # Ghi dòng của một section tùy loại (ruleset / mạng / ipset) và parse_deferred.
    def _write_rows(self, conn, doc, code: str, vid: int) -> None:
        for rs in (r for r in doc.rulesets if r["source"]["section_code"] == code):
            self._write_ruleset(conn, rs, vid)
        if code == "IPSET":
            self._write_sets(conn, self._ipset_sets(doc), vid)
        self._write_network(conn, code, vid, doc.records.get(code))
        self._write_deferred(conn, doc, code, vid)

    # Ghi chain, rule và set của một ruleset.
    def _write_ruleset(self, conn, rs: dict, vid: int) -> None:
        for chain in rs["chains"]:
            cid = conn.execute(f"INSERT INTO fw_chain({', '.join(rows.CHAIN_COLUMNS)}) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) "
                               "RETURNING chain_id", rows.chain_row(vid, rs["source"]["origin"], chain)).fetchone()[0]
            bulk_copy(conn, "fw_rule", rows.RULE_COLUMNS, (rows.rule_row(cid, vid, r) for r in chain["rules"]))
        if rs["source"]["section_code"] in _NFT_SECTIONS:  # set iptables thuộc version của section IPSET
            self._write_sets(conn, rs.get("sets") or [], vid)

    # Set của section IPSET: lấy từ ruleset iptables đầu tiên có set (không phải nft, vốn có set riêng).
    @staticmethod
    def _ipset_sets(doc) -> list[dict]:
        for rs in doc.rulesets:
            if rs["source"]["section_code"] not in _NFT_SECTIONS and rs.get("sets"):
                return rs["sets"]
        return []

    # Ghi fw_set và fw_set_member.
    @staticmethod
    def _write_sets(conn, sets: list[dict], vid: int) -> None:
        for s in sets:
            sid = conn.execute("INSERT INTO fw_set(version_id, name, type, family) VALUES (%s,%s,%s,%s) RETURNING set_id",
                               (vid, s["name"], s.get("type"), s.get("family"))).fetchone()[0]
            bulk_copy(conn, "fw_set_member", ("set_id", "member"), ((sid, m) for m in s.get("members", [])))

    # Ghi interface/route/ip_rule của section mạng.
    @staticmethod
    def _write_network(conn, code: str, vid: int, records) -> None:
        for table, data in rows.network_rows(code, vid, records).items():
            if data:
                bulk_copy(conn, table, _NETWORK_COLS[table], data)

    # Ghi parse_deferred của section này (unknown_section không có section nên không ghi).
    @staticmethod
    def _write_deferred(conn, doc, code: str, vid: int) -> None:
        data = [(vid, d.section_code, d.file_line, d.reason, d.raw) for d in doc.deferred if d.section_code == code]
        if data:
            bulk_copy(conn, "parse_deferred", ("version_id", "section_code", "file_line", "reason", "raw"), data)
