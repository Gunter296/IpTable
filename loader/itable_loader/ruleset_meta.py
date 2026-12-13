"""RulesetMetaWriter: ghi siêu dữ liệu ruleset theo snapshot (D-231) để Engine dựng lại input_hash từ DB."""
from __future__ import annotations

import psycopg
from psycopg.types.json import Jsonb

_NFT_SECTIONS = ("NFTABLES_JSON", "NF_TABLES_CONTAINER")


class RulesetMetaWriter:
    """Một dòng `snapshot_ruleset` cho mỗi ruleset của doc (nguồn, capture_quality, nơi chứa set)."""

    # Ghi mọi ruleset của doc cho snapshot_id.
    def write(self, conn: psycopg.Connection, doc, snapshot_id: int) -> None:
        for ord_, rs in enumerate(doc.rulesets):
            src = rs["source"]
            conn.execute(
                "INSERT INTO snapshot_ruleset(snapshot_id, ord, section_code, origin, source, capture_quality, sets_section) "
                "VALUES (%s,%s,%s,%s,%s,%s,%s)",
                (snapshot_id, ord_, src["section_code"], src["origin"], Jsonb(src), Jsonb(rs["capture_quality"]),
                 self._sets_section(rs)))

    # Section chứa set của ruleset: chính nó với nft, IPSET với iptables; None nếu không có set.
    @staticmethod
    def _sets_section(rs: dict) -> str | None:
        if not rs.get("sets"):
            return None
        code = rs["source"]["section_code"]
        return code if code in _NFT_SECTIONS else "IPSET"
