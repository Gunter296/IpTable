"""Server `retired` (D-053): đánh dấu/bỏ đánh dấu và tự kích hoạt lại khi có snapshot mới (spec Loader 7.6)."""
from __future__ import annotations

import psycopg

from .db import Database
from .repo import Repo

_LIVE = ("new", "open", "reopened")
REASON = "server_retired"


# Đánh dấu retired trên một connection: đóng mọi finding/edge đang mở.
def retire_in_tx(conn: psycopg.Connection, server_id: int, by: str) -> None:
    conn.execute("UPDATE server SET status = 'retired', retired_at = now(), retired_by = %s WHERE server_id = %s", (by, server_id))
    for table in ("finding_state", "edge_state"):
        conn.execute(f"UPDATE {table} SET status = 'closed', close_reason = %s, closed_at = now() "
                     "WHERE server_id = %s AND status = ANY(%s)", (REASON, server_id, list(_LIVE)))


# Bỏ đánh dấu trên một connection: chỉ dòng đóng vì server_retired quay về `open`.
def unretire_in_tx(conn: psycopg.Connection, server_id: int) -> None:
    conn.execute("UPDATE server SET status = 'active', retired_at = NULL, retired_by = NULL WHERE server_id = %s", (server_id,))
    for table in ("finding_state", "edge_state"):
        conn.execute(f"UPDATE {table} SET status = 'open', close_reason = NULL, closed_at = NULL "
                     "WHERE server_id = %s AND status = 'closed' AND close_reason = %s", (server_id, REASON))


# Thao tác của Web: đánh dấu server retired (một transaction).
def retire_server(db: Database, server_id: int, by: str) -> None:
    with db.tx() as conn:
        retire_in_tx(conn, server_id, by)


# Thao tác của Web: bỏ đánh dấu retired (một transaction).
def unretire_server(db: Database, server_id: int) -> None:
    with db.tx() as conn:
        unretire_in_tx(conn, server_id)


# Worker gặp snapshot mới của server retired: kích hoạt lại + ops_event(server_reactivated).
def reactivate_if_retired(conn: psycopg.Connection, server_id: int, snapshot_id: int, batch_id: str | None) -> bool:
    row = conn.execute("SELECT status FROM server WHERE server_id = %s", (server_id,)).fetchone()
    if row is None or row[0] != "retired":
        return False
    unretire_in_tx(conn, server_id)
    Repo.ops_event(conn, "server_reactivated", "info", server_id, snapshot_id, batch_id, {})
    return True
