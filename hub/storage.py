"""SQLite persistence layer for the quorum edge sensor hub.

Tokens are stored strictly as SHA-256 hashes; plaintext tokens are only
returned once at registration time.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import secrets
import sqlite3
import threading
from pathlib import Path
from typing import Any

DEFAULT_CONFIG_TTL_SECONDS = 86400
DEFAULT_HEARTBEAT_SECONDS = 30
DEFAULT_TRAFFIC_LIMIT_BYTES_DAY = 524_288_000  # 500 MiB


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def isoformat(value: dt.datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=dt.timezone.utc)
    return value.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_rfc3339(value: str | None) -> dt.datetime | None:
    if not value:
        return None
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def make_etag(payload: dict[str, Any]) -> str:
    digest = hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()[:24]
    return f'"{digest}"'


def default_config_payload(now: dt.datetime | None = None) -> dict[str, Any]:
    """Minimal generic config with plain connectivity controls and sample checks."""
    now = now or utcnow()
    return {
        "config_rev": "r1",
        "expires_at": isoformat(now + dt.timedelta(seconds=DEFAULT_CONFIG_TTL_SECONDS)),
        "heartbeat_s": DEFAULT_HEARTBEAT_SECONDS,
        "traffic_limit_bytes_day": DEFAULT_TRAFFIC_LIMIT_BYTES_DAY,
        "profiles": {},
        "tasks": [
            {
                "task_id": "ctl-dns-plain",
                "target_id": "dns-public",
                "target": "example.com",
                "check": "dns",
                "path": "plain",
                "profile_id": None,
                "interval_s": 30,
                "timeout_s": 5,
                "control_ids": [],
            },
            {
                "task_id": "ctl-https-plain",
                "target_id": "https-public",
                "target": "https://example.com",
                "check": "https",
                "path": "plain",
                "profile_id": None,
                "interval_s": 30,
                "timeout_s": 10,
                "control_ids": [],
            },
            {
                "task_id": "ctl-udp-plain",
                "target_id": "udp-public",
                "target": "1.1.1.1:53",
                "check": "udp",
                "path": "plain",
                "profile_id": None,
                "interval_s": 30,
                "timeout_s": 5,
                "control_ids": [],
            },
        ],
    }


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS sensors (
    sensor_id TEXT PRIMARY KEY,
    token_hash TEXT NOT NULL,
    region TEXT,
    isp TEXT NOT NULL,
    net_type TEXT NOT NULL DEFAULT 'wired',
    independence_group TEXT NOT NULL,
    group_verified INTEGER NOT NULL DEFAULT 0,
    maintenance INTEGER NOT NULL DEFAULT 0,
    revoked_at TEXT,
    traffic_limit_bytes_day INTEGER NOT NULL DEFAULT 524288000,
    config_override_json TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS config_revs (
    config_rev TEXT PRIMARY KEY,
    payload_json TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS heartbeats (
    sensor_id TEXT PRIMARY KEY,
    boot_id TEXT NOT NULL,
    first_boot_seen_at TEXT NOT NULL,
    last_heartbeat_at TEXT NOT NULL,
    warmup_ok_count INTEGER NOT NULL DEFAULT 0,
    agent_version TEXT,
    config_rev TEXT
);

CREATE TABLE IF NOT EXISTS results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    sensor_id TEXT NOT NULL,
    result_id TEXT NOT NULL,
    boot_id TEXT NOT NULL,
    cycle_id INTEGER NOT NULL,
    config_rev TEXT NOT NULL,
    task_id TEXT NOT NULL,
    target_id TEXT NOT NULL,
    check_type TEXT NOT NULL,
    path TEXT NOT NULL,
    route_key TEXT,
    measured_at TEXT NOT NULL,
    received_at TEXT NOT NULL,
    outcome TEXT NOT NULL,
    reason TEXT,
    metrics_json TEXT,
    payload_hash TEXT NOT NULL,
    UNIQUE(sensor_id, result_id)
);

CREATE INDEX IF NOT EXISTS idx_results_sensor_measured
    ON results(sensor_id, measured_at);

CREATE INDEX IF NOT EXISTS idx_results_target_measured
    ON results(target_id, measured_at);

CREATE INDEX IF NOT EXISTS idx_results_measured
    ON results(measured_at);

CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_key TEXT NOT NULL,
    target_id TEXT NOT NULL,
    check_type TEXT NOT NULL,
    path TEXT NOT NULL,
    state TEXT NOT NULL,
    opened_at TEXT NOT NULL,
    closed_at TEXT,
    isp_limited INTEGER NOT NULL DEFAULT 0,
    insufficient_data INTEGER NOT NULL DEFAULT 0,
    summary_json TEXT
);
"""


class HubStorage:
    """Thread-safe SQLite store for sensors, heartbeats, results and incidents."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self._lock = threading.RLock()
        self._db_path = str(db_path)
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL")
            self._conn.execute("PRAGMA foreign_keys=ON")
            self._conn.executescript(SCHEMA_SQL)
            self._ensure_default_config()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _ensure_default_config(self) -> None:
        row = self._conn.execute(
            "SELECT config_rev FROM config_revs WHERE active = 1 LIMIT 1"
        ).fetchone()
        if row is None:
            payload = default_config_payload()
            self._conn.execute(
                "INSERT INTO config_revs (config_rev, payload_json, active, created_at) VALUES (?, ?, 1, ?)",
                (payload["config_rev"], canonical_json(payload), isoformat(utcnow())),
            )
            self._conn.commit()

    def set_active_config(self, payload: dict[str, Any]) -> None:
        rev = str(payload["config_rev"])
        with self._lock:
            self._conn.execute("UPDATE config_revs SET active = 0")
            self._conn.execute(
                """
                INSERT INTO config_revs (config_rev, payload_json, active, created_at)
                VALUES (?, ?, 1, ?)
                ON CONFLICT(config_rev) DO UPDATE SET payload_json = excluded.payload_json, active = 1
                """,
                (rev, canonical_json(payload), isoformat(utcnow())),
            )
            self._conn.commit()

    def get_active_config_rev(self) -> dict[str, Any]:
        with self._lock:
            row = self._conn.execute(
                "SELECT config_rev, payload_json FROM config_revs WHERE active = 1 LIMIT 1"
            ).fetchone()
            assert row is not None
            return json.loads(row["payload_json"])

    def register_sensor(
        self,
        sensor_id: str,
        *,
        isp: str,
        net_type: str = "wired",
        region: str = "region-a",
        independence_group: str | None = None,
        group_verified: bool = True,
        traffic_limit_bytes_day: int = DEFAULT_TRAFFIC_LIMIT_BYTES_DAY,
        config_override: dict[str, Any] | None = None,
        token: str | None = None,
    ) -> tuple[dict[str, Any], str]:
        sensor_id = sensor_id.strip()
        if not sensor_id:
            raise ValueError("sensor_id is required")
        if net_type not in ("wired", "mobile"):
            raise ValueError("net_type must be 'wired' or 'mobile'")
        plain_token = token or secrets.token_urlsafe(32)
        group = independence_group or f"{region}-{isp}-{sensor_id}"
        now = isoformat(utcnow())
        override_str = canonical_json(config_override) if config_override else None
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO sensors (
                    sensor_id, token_hash, region, isp, net_type,
                    independence_group, group_verified, maintenance, revoked_at,
                    traffic_limit_bytes_day, config_override_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 0, NULL, ?, ?, ?, ?)
                ON CONFLICT(sensor_id) DO UPDATE SET
                    token_hash = excluded.token_hash,
                    region = excluded.region,
                    isp = excluded.isp,
                    net_type = excluded.net_type,
                    independence_group = excluded.independence_group,
                    group_verified = excluded.group_verified,
                    revoked_at = NULL,
                    traffic_limit_bytes_day = excluded.traffic_limit_bytes_day,
                    config_override_json = excluded.config_override_json,
                    updated_at = excluded.updated_at
                """,
                (
                    sensor_id,
                    hash_token(plain_token),
                    region,
                    isp,
                    net_type,
                    group,
                    1 if group_verified else 0,
                    int(traffic_limit_bytes_day),
                    override_str,
                    now,
                    now,
                ),
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT * FROM sensors WHERE sensor_id = ?", (sensor_id,)
            ).fetchone()
            return dict(row), plain_token

    def auth_sensor(self, token: str) -> dict[str, Any] | None:
        if not token:
            return None
        digest = hash_token(token)
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM sensors WHERE token_hash = ? AND revoked_at IS NULL",
                (digest,),
            ).fetchone()
            return dict(row) if row else None

    def build_sensor_config(
        self, sensor: dict[str, Any], now: dt.datetime | None = None
    ) -> tuple[str, dict[str, Any]]:
        now = now or utcnow()
        base = self.get_active_config_rev()
        cfg = json.loads(json.dumps(base))
        override = (
            json.loads(sensor["config_override_json"])
            if sensor.get("config_override_json")
            else {}
        )
        # Renew expires_at when past half TTL and persist it so ETag stays stable.
        existing_exp = parse_rfc3339(cfg.get("expires_at"))
        renew_window = dt.timedelta(seconds=DEFAULT_CONFIG_TTL_SECONDS // 2)
        if existing_exp is None or existing_exp <= now + renew_window:
            new_exp = isoformat(now + dt.timedelta(seconds=DEFAULT_CONFIG_TTL_SECONDS))
            cfg["expires_at"] = new_exp
            base["expires_at"] = new_exp
            with self._lock:
                self._conn.execute(
                    "UPDATE config_revs SET payload_json = ? WHERE config_rev = ?",
                    (canonical_json(base), cfg["config_rev"]),
                )
                self._conn.commit()
        cfg["traffic_limit_bytes_day"] = int(
            override.get("traffic_limit_bytes_day")
            or sensor.get("traffic_limit_bytes_day")
            or DEFAULT_TRAFFIC_LIMIT_BYTES_DAY
        )
        if isinstance(override.get("tasks"), list):
            cfg["tasks"] = override["tasks"]
        if isinstance(override.get("profiles"), dict):
            cfg["profiles"] = {**(cfg.get("profiles") or {}), **override["profiles"]}
        return make_etag(cfg), cfg

    def record_heartbeat(
        self,
        sensor_id: str,
        *,
        boot_id: str,
        agent_version: str | None = None,
        config_rev: str | None = None,
        now: dt.datetime | None = None,
    ) -> dict[str, Any]:
        now = now or utcnow()
        now_s = isoformat(now)
        with self._lock:
            cur = self._conn.execute(
                "SELECT * FROM heartbeats WHERE sensor_id = ?", (sensor_id,)
            ).fetchone()
            if cur is None or cur["boot_id"] != boot_id:
                self._conn.execute(
                    """
                    INSERT INTO heartbeats (
                        sensor_id, boot_id, first_boot_seen_at, last_heartbeat_at,
                        warmup_ok_count, agent_version, config_rev
                    ) VALUES (?, ?, ?, ?, 0, ?, ?)
                    ON CONFLICT(sensor_id) DO UPDATE SET
                        boot_id = excluded.boot_id,
                        first_boot_seen_at = excluded.first_boot_seen_at,
                        last_heartbeat_at = excluded.last_heartbeat_at,
                        warmup_ok_count = 0,
                        agent_version = excluded.agent_version,
                        config_rev = excluded.config_rev
                    """,
                    (sensor_id, boot_id, now_s, now_s, agent_version, config_rev),
                )
            else:
                self._conn.execute(
                    """
                    UPDATE heartbeats
                    SET last_heartbeat_at = ?, agent_version = ?, config_rev = ?
                    WHERE sensor_id = ?
                    """,
                    (now_s, agent_version, config_rev, sensor_id),
                )
            self._conn.commit()
            active = self.get_active_config_rev()
            return {
                "config_rev": active["config_rev"],
                "server_time": now_s,
                "recheck_ids": [],
            }

    def _resolve_task_meta(
        self, sensor_id: str, task_id: str
    ) -> dict[str, Any] | None:
        cfg = self.get_active_config_rev()
        row = self._conn.execute(
            "SELECT config_override_json FROM sensors WHERE sensor_id = ?",
            (sensor_id,),
        ).fetchone()
        override = (
            json.loads(row["config_override_json"])
            if row and row["config_override_json"]
            else {}
        )
        tasks = override.get("tasks") if isinstance(override.get("tasks"), list) else cfg.get("tasks") or []
        for task in tasks:
            if isinstance(task, dict) and task.get("task_id") == task_id:
                return task
        return None

    def record_result(
        self,
        sensor_id: str,
        record: dict[str, Any],
        now: dt.datetime | None = None,
    ) -> tuple[str, dict[str, Any]]:
        """Persist one measurement idempotently.

        Returns ('accepted' | 'duplicate' | 'conflict' | 'invalid', body).
        """
        now = now or utcnow()
        result_id = str(record["result_id"])
        try:
            cycle_id = int(record["cycle_id"])
        except (TypeError, ValueError):
            return "invalid", {"error": "cycle_id must be an integer"}
        task_id = str(record["task_id"])
        target_id = record.get("target_id")
        check_type = record.get("check")
        path = record.get("path")
        if not (target_id and check_type and path):
            meta = self._resolve_task_meta(sensor_id, task_id)
            if meta is None:
                return "invalid", {"error": f"unknown task_id: {task_id}"}
            target_id = target_id or meta.get("target_id")
            check_type = check_type or meta.get("check")
            path = path or meta.get("path")
        if not (target_id and check_type and path):
            return "invalid", {"error": "missing target_id/check/path"}

        p_hash = hashlib.sha256(canonical_json(record).encode("utf-8")).hexdigest()
        with self._lock:
            existing = self._conn.execute(
                "SELECT payload_hash FROM results WHERE sensor_id = ? AND result_id = ?",
                (sensor_id, result_id),
            ).fetchone()
            if existing is not None:
                if existing["payload_hash"] == p_hash:
                    return "duplicate", {"status": "duplicate", "result_id": result_id}
                return "conflict", {"error": "conflicting duplicate result_id"}

            self._conn.execute(
                """
                INSERT INTO results (
                    sensor_id, result_id, boot_id, cycle_id, config_rev,
                    task_id, target_id, check_type, path, route_key,
                    measured_at, received_at, outcome, reason, metrics_json, payload_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    sensor_id,
                    result_id,
                    str(record["boot_id"]),
                    cycle_id,
                    str(record["config_rev"]),
                    task_id,
                    str(target_id),
                    str(check_type),
                    str(path),
                    record.get("route_key"),
                    str(record["measured_at"]),
                    isoformat(now),
                    str(record["outcome"]),
                    record.get("reason"),
                    canonical_json(record.get("metrics") or {}),
                    p_hash,
                ),
            )
            if record.get("outcome") == "ok":
                self._conn.execute(
                    """
                    UPDATE heartbeats
                    SET warmup_ok_count = warmup_ok_count + 1
                    WHERE sensor_id = ? AND boot_id = ?
                    """,
                    (sensor_id, str(record["boot_id"])),
                )
            self._conn.commit()
            return "accepted", {"status": "accepted", "result_id": result_id}

    def list_sensors(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM sensors ORDER BY sensor_id"
            ).fetchall()
            return [dict(r) for r in rows]

    def get_heartbeats(self) -> dict[str, dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM heartbeats").fetchall()
            return {r["sensor_id"]: dict(r) for r in rows}

    def get_recent_results(self, since: dt.datetime) -> list[dict[str, Any]]:
        since_s = isoformat(since)
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM results WHERE measured_at >= ? ORDER BY measured_at ASC",
                (since_s,),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_open_incidents(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM incidents WHERE state = 'open' ORDER BY opened_at DESC"
            ).fetchall()
            return [dict(r) for r in rows]

    def upsert_incident(
        self,
        *,
        incident_key: str,
        target_id: str,
        check_type: str,
        path: str,
        isp_limited: bool,
        summary: dict[str, Any],
        now: dt.datetime,
    ) -> dict[str, Any]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM incidents WHERE incident_key = ? AND state = 'open' LIMIT 1",
                (incident_key,),
            ).fetchone()
            if row is None:
                cur = self._conn.execute(
                    """
                    INSERT INTO incidents (
                        incident_key, target_id, check_type, path, state,
                        opened_at, isp_limited, insufficient_data, summary_json
                    ) VALUES (?, ?, ?, ?, 'open', ?, ?, 0, ?)
                    """,
                    (
                        incident_key,
                        target_id,
                        check_type,
                        path,
                        isoformat(now),
                        1 if isp_limited else 0,
                        canonical_json(summary),
                    ),
                )
                self._conn.commit()
                row = self._conn.execute(
                    "SELECT * FROM incidents WHERE id = ?", (cur.lastrowid,)
                ).fetchone()
            else:
                self._conn.execute(
                    """
                    UPDATE incidents
                    SET isp_limited = ?, insufficient_data = 0, summary_json = ?
                    WHERE id = ?
                    """,
                    (1 if isp_limited else 0, canonical_json(summary), row["id"]),
                )
                self._conn.commit()
                row = self._conn.execute(
                    "SELECT * FROM incidents WHERE id = ?", (row["id"],)
                ).fetchone()
            return dict(row)

    def close_incident(
        self, incident_id: int, summary: dict[str, Any], now: dt.datetime
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                UPDATE incidents
                SET state = 'closed', closed_at = ?, insufficient_data = 0, summary_json = ?
                WHERE id = ?
                """,
                (isoformat(now), canonical_json(summary), incident_id),
            )
            self._conn.commit()
