"""Durable on-disk result queue.

Results are stored in SQLite (WAL, ``synchronous=FULL``) so a power loss cannot
lose an accepted result.  The queue is bounded by both item count and byte size;
on overflow the oldest entries are removed and ``dropped_count`` grows.

Heartbeats are intentionally *not* stored here: only measurement results enter
the queue (see the contract, "Heartbeat не ставится в очередь").  Original
``result_id`` and ``measured_at`` are preserved verbatim, so a delayed delivery
still carries the identifiers of the measurement itself.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping

MAX_QUEUE_ITEMS = 5000
MAX_QUEUE_BYTES = 10 * 1024 * 1024
DEFAULT_DB_NAME = "results-queue.sqlite3"

_REQUIRED_RESULT_FIELDS = ("result_id", "measured_at")


@dataclass(frozen=True)
class QueueItem:
    seq: int
    result_id: str
    payload: Mapping[str, Any]
    measured_at: str
    isolated: bool
    attempts: int


@dataclass(frozen=True)
class QueueStats:
    items: int
    bytes: int
    isolated: int
    dropped_count: int
    max_items: int
    max_bytes: int


class ResultQueue:
    """Bounded, durable FIFO queue of result payloads."""

    def __init__(
        self,
        state_dir: str | Path,
        *,
        max_items: int = MAX_QUEUE_ITEMS,
        max_bytes: int = MAX_QUEUE_BYTES,
        db_name: str = DEFAULT_DB_NAME,
    ) -> None:
        if max_items <= 0 or max_bytes <= 0:
            raise ValueError("queue limits must be positive")
        self._max_items = int(max_items)
        self._max_bytes = int(max_bytes)
        self._lock = threading.Lock()
        directory = Path(state_dir)
        directory.mkdir(parents=True, exist_ok=True)
        self._path = directory / db_name
        self._conn = sqlite3.connect(
            str(self._path), timeout=30.0, check_same_thread=False
        )
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA synchronous=FULL")
            self._conn.execute("PRAGMA busy_timeout=30000")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS results (
                    seq         INTEGER PRIMARY KEY AUTOINCREMENT,
                    result_id   TEXT NOT NULL UNIQUE,
                    payload     TEXT NOT NULL,
                    measured_at TEXT NOT NULL,
                    isolated    INTEGER NOT NULL DEFAULT 0,
                    attempts    INTEGER NOT NULL DEFAULT 0,
                    last_error  TEXT,
                    created_at  TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS meta (
                    key   TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                "INSERT OR IGNORE INTO meta(key, value) VALUES ('dropped_count', '0')"
            )
            self._conn.commit()

    # -- properties ---------------------------------------------------------

    @property
    def path(self) -> Path:
        return self._path

    # -- helpers ------------------------------------------------------------

    @staticmethod
    def _payload_text(payload: Mapping[str, Any]) -> str:
        try:
            return json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"result payload is not JSON serializable: {exc}") from None

    def _totals(self) -> tuple[int, int]:
        row = self._conn.execute(
            "SELECT COUNT(*) AS items, COALESCE(SUM(LENGTH(CAST(payload AS BLOB))), 0)"
            " AS bytes FROM results"
        ).fetchone()
        return int(row["items"]), int(row["bytes"])

    def _dropped(self) -> int:
        row = self._conn.execute(
            "SELECT value FROM meta WHERE key = 'dropped_count'"
        ).fetchone()
        return int(row["value"]) if row else 0

    def _bump_dropped(self, count: int) -> None:
        if count <= 0:
            return
        self._conn.execute(
            "UPDATE meta SET value = CAST(CAST(value AS INTEGER) + ? AS TEXT)"
            " WHERE key = 'dropped_count'",
            (count,),
        )

    def _enforce_limits(self) -> int:
        """Drop oldest rows until both limits hold. Returns the number dropped."""

        dropped = 0
        items, size = self._totals()
        while items > self._max_items or size > self._max_bytes:
            row = self._conn.execute(
                "SELECT seq, LENGTH(CAST(payload AS BLOB)) AS size"
                " FROM results ORDER BY seq ASC LIMIT 1"
            ).fetchone()
            if row is None:
                break
            self._conn.execute("DELETE FROM results WHERE seq = ?", (row["seq"],))
            dropped += 1
            items -= 1
            size -= int(row["size"])
        self._bump_dropped(dropped)
        return dropped

    # -- public API ---------------------------------------------------------

    def enqueue(self, payload: Mapping[str, Any]) -> bool:
        """Store a result. Returns False for an identical duplicate.

        A duplicate ``result_id`` with *different* content is rejected with
        :class:`ValueError`; hub resolves such a pair as 409, and the sensor must
        not silently overwrite the original measurement.
        """

        for field_name in _REQUIRED_RESULT_FIELDS:
            value = payload.get(field_name)
            if not isinstance(value, str) or not value:
                raise ValueError(f"result payload is missing {field_name!r}")
        text = self._payload_text(payload)
        if len(text.encode("utf-8")) > self._max_bytes:
            raise ValueError("result payload exceeds the queue byte limit")
        result_id = str(payload["result_id"])
        measured_at = str(payload["measured_at"])
        with self._lock, self._conn:
            existing = self._conn.execute(
                "SELECT payload FROM results WHERE result_id = ?", (result_id,)
            ).fetchone()
            if existing is not None:
                if existing["payload"] == text:
                    return False
                raise ValueError(
                    "result_id already queued with different content"
                )
            self._conn.execute(
                "INSERT INTO results(result_id, payload, measured_at, created_at)"
                " VALUES (?, ?, ?, ?)",
                (result_id, text, measured_at, _utc_now()),
            )
            self._enforce_limits()
        return True

    def peek(self, limit: int = 10, *, include_isolated: bool = False) -> list[QueueItem]:
        """Return the oldest pending entries without removing them."""

        if limit <= 0:
            return []
        condition = "" if include_isolated else "WHERE isolated = 0"
        with self._lock:
            rows = self._conn.execute(
                f"SELECT seq, result_id, payload, measured_at, isolated, attempts"
                f" FROM results {condition} ORDER BY seq ASC LIMIT ?",
                (int(limit),),
            ).fetchall()
        items: list[QueueItem] = []
        for row in rows:
            try:
                payload = json.loads(row["payload"])
            except json.JSONDecodeError:
                # A corrupt row must not block the queue forever.
                self.drop(row["result_id"], error="corrupt payload")
                continue
            items.append(
                QueueItem(
                    seq=int(row["seq"]),
                    result_id=row["result_id"],
                    payload=payload,
                    measured_at=row["measured_at"],
                    isolated=bool(row["isolated"]),
                    attempts=int(row["attempts"]),
                )
            )
        return items

    def ack(self, result_ids: Iterable[str]) -> int:
        """Remove delivered results. Returns the number of removed rows."""

        ids = [str(item) for item in result_ids]
        if not ids:
            return 0
        removed = 0
        with self._lock, self._conn:
            for result_id in ids:
                cursor = self._conn.execute(
                    "DELETE FROM results WHERE result_id = ?", (result_id,)
                )
                removed += cursor.rowcount
        return removed

    def drop(self, result_id: str, *, error: str | None = None) -> bool:
        """Remove an unusable result (400/422, corrupt row)."""

        with self._lock, self._conn:
            if error:
                self._conn.execute(
                    "UPDATE results SET last_error = ? WHERE result_id = ?",
                    (error[:500], result_id),
                )
            cursor = self._conn.execute(
                "DELETE FROM results WHERE result_id = ?", (result_id,)
            )
            return cursor.rowcount > 0

    def mark_isolated(self, result_id: str, *, error: str | None = None) -> bool:
        """Mark a result as isolated after a 409 (same id, different content).

        Isolated rows are kept for diagnostics, are not retried and still count
        towards the queue limits, so they are eventually evicted as oldest.
        """

        with self._lock, self._conn:
            cursor = self._conn.execute(
                "UPDATE results SET isolated = 1, last_error = ? WHERE result_id = ?",
                ((error or "409 conflict")[:500], result_id),
            )
            return cursor.rowcount > 0

    def note_attempt(self, result_id: str, *, error: str | None = None) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE results SET attempts = attempts + 1, last_error = ?"
                " WHERE result_id = ?",
                ((error or "")[:500] or None, result_id),
            )

    def stats(self) -> QueueStats:
        with self._lock:
            items, size = self._totals()
            isolated = int(
                self._conn.execute(
                    "SELECT COUNT(*) AS n FROM results WHERE isolated = 1"
                ).fetchone()["n"]
            )
            dropped = self._dropped()
        return QueueStats(
            items=items,
            bytes=size,
            isolated=isolated,
            dropped_count=dropped,
            max_items=self._max_items,
            max_bytes=self._max_bytes,
        )

    def close(self) -> None:
        with self._lock:
            try:
                self._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            except sqlite3.Error:
                pass
            self._conn.close()


def _utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
