"""Đọc/ghi `finding_state` và `edge_state` theo danh sách chuyển trạng thái (spec Loader 7.4, 7.5)."""
from __future__ import annotations

from datetime import datetime

import psycopg

from .lifecycle import StateRow, Transition

_LIVE = ("new", "open", "reopened")


class StateStore:
    """Một lớp cho hai bảng trạng thái: `kind` ∈ {"finding", "edge"}."""

    # Các dòng hiện có của server; dòng cạnh lấy family từ `edge` của last_run_id (policy_code = EDGE:<family>).
    def load(self, conn: psycopg.Connection, kind: str, server_id: int) -> list[StateRow]:
        if kind == "finding":
            sql = "SELECT finding_key, policy_code, status, reopen_count FROM finding_state WHERE server_id = %s"
        else:
            sql = ("SELECT es.edge_key, 'EDGE:' || COALESCE(e.family, '?'), es.status, es.reopen_count FROM edge_state es "
                   "LEFT JOIN edge e ON e.run_id = es.last_run_id AND e.edge_key = es.edge_key WHERE es.server_id = %s")
        return [StateRow(*r) for r in conn.execute(sql, (server_id,)).fetchall()]

    # Áp các chuyển trạng thái; `info[key] = (severity, message)` và `policies[key]` chỉ dùng cho finding.
    def apply(self, conn, kind: str, server_id: int, transitions: list[Transition], run_id: int | None, t: datetime,
              info: dict[str, tuple] | None = None, policies: dict[str, str] | None = None) -> None:
        for tr in transitions:
            sev, msg = (info or {}).get(tr.key, (None, None))
            if tr.is_new:
                self._insert(conn, kind, server_id, tr.key, run_id, t, sev, msg, (policies or {}).get(tr.key))
            else:
                self._update(conn, kind, server_id, tr, run_id, t, sev, msg)

    # Chèn dòng mới (status `new`).
    @staticmethod
    def _insert(conn, kind, server_id, key, run_id, t, sev, msg, policy) -> None:
        if kind == "finding":
            conn.execute("INSERT INTO finding_state(server_id, finding_key, policy_code, status, first_seen, last_seen, "
                         "last_severity, last_message, last_run_id) VALUES (%s,%s,%s,'new',%s,%s,%s,%s,%s)",
                         (server_id, key, policy, t, t, sev, msg, run_id))
        else:
            conn.execute("INSERT INTO edge_state(server_id, edge_key, status, first_seen, last_seen, last_run_id) "
                         "VALUES (%s,%s,'new',%s,%s,%s)", (server_id, key, t, t, run_id))

    # Cập nhật dòng đã có theo Transition.
    @staticmethod
    def _update(conn, kind, server_id, tr: Transition, run_id, t, sev, msg) -> None:
        table, kcol = ("finding_state", "finding_key") if kind == "finding" else ("edge_state", "edge_key")
        sets, args = ["status = %s"], [tr.new_status]
        if tr.touch_last_seen:
            sets += ["last_seen = %s", "last_run_id = %s"]
            args += [t, run_id]
        if tr.set_resolved_at:
            sets.append("resolved_at = %s")
            args.append(t)
        if tr.inc_reopen:
            sets += ["reopen_count = reopen_count + 1", "resolved_at = NULL"]
        if kind == "finding" and tr.touch_last_seen:
            sets += ["last_severity = %s", "last_message = %s"]
            args += [sev, msg]
        conn.execute(f"UPDATE {table} SET {', '.join(sets)} WHERE server_id = %s AND {kcol} = %s", (*args, server_id, tr.key))

    # Khoá finding đang mở của server mà policy không nằm trong `evaluated` (không kiểm lại được).
    @staticmethod
    def unverified_open(conn, server_id: int, evaluated: set[str]) -> list[str]:
        rows = conn.execute("SELECT finding_key, policy_code FROM finding_state WHERE server_id = %s AND status = ANY(%s) "
                            "ORDER BY finding_key", (server_id, list(_LIVE))).fetchall()
        return [k for k, p in rows if p not in evaluated]
