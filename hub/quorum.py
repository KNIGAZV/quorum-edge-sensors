"""Quorum evaluation engine for distributed edge sensors.

Core guarantees:
1. A single sensor or a single independence group never declares a global outage.
2. Service check failures are ignored when the sensor's plain internet controls
   failed in the same cycle (isolates local ISP / host outage from service outage).
3. New or freshly restarted sensors must pass warmup before voting.
4. Time-based series continuity (2 consecutive identical outcomes within a
   bounded interval) prevents transient single-packet blips from firing alerts.
5. Failures confined to one ISP across >=2 groups are tagged ``isp_limited``.
"""

from __future__ import annotations

import datetime as dt
import json
from typing import Any

from .storage import HubStorage, isoformat, parse_rfc3339, utcnow

MIN_INDEPENDENT_GROUPS = 2
CONNECTION_LOST_SECONDS = 120
WARMUP_SECONDS = 180
WARMUP_OK_RESULTS = 3
SERIES_LENGTH = 2
LOOKBACK_SECONDS = 3600


def _sensor_state(
    sensor: dict[str, Any], hb: dict[str, Any] | None, now: dt.datetime
) -> tuple[str, bool]:
    if sensor.get("revoked_at"):
        return "revoked", False
    if sensor.get("maintenance"):
        return "maintenance", False
    if hb is None:
        return "offline", False
    last_hb = parse_rfc3339(hb.get("last_heartbeat_at"))
    first_boot = parse_rfc3339(hb.get("first_boot_seen_at"))
    if last_hb is None or (now - last_hb).total_seconds() > CONNECTION_LOST_SECONDS:
        return "offline", False
    warmed = (
        first_boot is not None
        and (now - first_boot).total_seconds() >= WARMUP_SECONDS
        and int(hb.get("warmup_ok_count") or 0) >= WARMUP_OK_RESULTS
    )
    return ("online" if warmed else "warming_up"), warmed


def _latest_series(
    rows: list[dict[str, Any]], interval_s: int, now: dt.datetime
) -> tuple[str | None, bool, dt.datetime | None]:
    """Return (series_outcome, is_fresh, latest_ts) using time-based continuity."""
    valid = [r for r in rows if r["outcome"] in ("ok", "fail")]
    if len(valid) < SERIES_LENGTH:
        return None, False, None
    max_gap = max(interval_s * 3, 180)
    tail = valid[-SERIES_LENGTH:]
    outcomes = {r["outcome"] for r in tail}
    if len(outcomes) != 1:
        return None, False, None
    t0 = parse_rfc3339(tail[0]["measured_at"])
    t1 = parse_rfc3339(tail[-1]["measured_at"])
    if t0 is None or t1 is None:
        return None, False, None
    if (t1 - t0).total_seconds() > max_gap:
        return None, False, t1
    fresh = (now - t1).total_seconds() <= max_gap
    return tail[-1]["outcome"], fresh, t1


def _shared_window(
    group_rows: list[dict[str, Any]], interval_s: int, now: dt.datetime
) -> bool:
    fresh_rows = [g for g in group_rows if g["series_fresh"] and g["latest_ts"] is not None]
    if len(fresh_rows) < MIN_INDEPENDENT_GROUPS:
        return False
    window = max(interval_s * 3, 180)
    times = [g["latest_ts"] for g in fresh_rows]
    return (max(times) - min(times)).total_seconds() <= window and (
        now - max(times)
    ).total_seconds() <= window


def evaluate_quorum(
    storage: HubStorage,
    now: dt.datetime | None = None,
    *,
    update_incidents: bool = True,
) -> dict[str, Any]:
    now = now or utcnow()
    sensors = storage.list_sensors()
    heartbeats = storage.get_heartbeats()
    config = storage.get_active_config_rev()
    tasks_by_id = {t["task_id"]: t for t in config.get("tasks") or []}

    sensor_views: list[dict[str, Any]] = []
    voting_sensors: dict[str, dict[str, Any]] = {}
    all_groups: set[str] = set()
    active_groups: set[str] = set()

    for sensor in sensors:
        sid = sensor["sensor_id"]
        hb = heartbeats.get(sid)
        state, warmed = _sensor_state(sensor, hb, now)
        group = sensor["independence_group"]
        verified = bool(sensor.get("group_verified"))
        if not sensor.get("revoked_at"):
            all_groups.add(group)
        if state == "online" and verified:
            active_groups.add(group)
            voting_sensors[sid] = sensor
        sensor_views.append(
            {
                "sensor": sid,
                "state": state,
                "region": sensor.get("region"),
                "isp": sensor.get("isp"),
                "net_type": sensor.get("net_type"),
                "group": group,
                "group_verified": verified,
                "warmup_ready": warmed,
                "warmup_ok_count": int((hb or {}).get("warmup_ok_count") or 0),
                "last_heartbeat_at": (hb or {}).get("last_heartbeat_at"),
            }
        )

    results = storage.get_recent_results(now - dt.timedelta(seconds=LOOKBACK_SECONDS))

    # Index plain control outcomes by (sensor_id, boot_id, cycle_id, task_id)
    control_outcomes: dict[tuple[str, str, int, str], str] = {}
    for r in results:
        if r["path"] == "plain":
            control_outcomes[
                (r["sensor_id"], r["boot_id"], int(r["cycle_id"]), r["task_id"])
            ] = r["outcome"]

    # Group valid observations by target_id
    by_target: dict[str, list[dict[str, Any]]] = {}
    target_meta: dict[str, dict[str, Any]] = {}
    for task in config.get("tasks") or []:
        target_meta[task["target_id"]] = {
            "check": task["check"],
            "path": task["path"],
            "interval_s": int(task.get("interval_s") or 60),
            "control_ids": list(task.get("control_ids") or []),
        }
        by_target.setdefault(task["target_id"], [])

    for r in results:
        sid = r["sensor_id"]
        if sid not in voting_sensors:
            continue
        task = tasks_by_id.get(r["task_id"])
        control_ids = list((task or {}).get("control_ids") or [])
        # Gate non-plain checks on plain connectivity controls from the same cycle.
        if r["path"] != "plain" and control_ids:
            controls_ok = True
            for cid in control_ids:
                c_out = control_outcomes.get((sid, r["boot_id"], int(r["cycle_id"]), cid))
                if c_out != "ok":
                    controls_ok = False
                    break
            if not controls_ok:
                continue
        tid = r["target_id"]
        target_meta.setdefault(
            tid,
            {
                "check": r["check_type"],
                "path": r["path"],
                "interval_s": 60,
                "control_ids": control_ids,
            },
        )
        by_target.setdefault(tid, []).append(r)

    checks_out: list[dict[str, Any]] = []
    any_quorum_fail = False
    open_incidents_map = {
        inc["incident_key"]: inc for inc in storage.get_open_incidents()
    }

    for tid in sorted(by_target):
        meta = target_meta[tid]
        interval_s = meta["interval_s"]
        rows = by_target[tid]

        by_group: dict[str, list[dict[str, Any]]] = {}
        for r in rows:
            grp = voting_sensors[r["sensor_id"]]["independence_group"]
            by_group.setdefault(grp, []).append(r)

        group_views: list[dict[str, Any]] = []
        fail_groups: list[dict[str, Any]] = []
        ok_groups: list[dict[str, Any]] = []
        ok_total = 0
        fail_total = 0

        for grp in sorted(by_group):
            g_rows = by_group[grp]
            g_ok = sum(1 for r in g_rows if r["outcome"] == "ok")
            g_fail = sum(1 for r in g_rows if r["outcome"] == "fail")
            ok_total += g_ok
            fail_total += g_fail
            s_out, s_fresh, latest_ts = _latest_series(g_rows, interval_s, now)
            isp = voting_sensors[g_rows[-1]["sensor_id"]]["isp"]
            g_entry = {
                "group": grp,
                "isp": isp,
                "series_outcome": s_out,
                "series_fresh": s_fresh,
                "latest_ts": latest_ts,
                "latest_series_at": isoformat(latest_ts),
                "observations_ok": g_ok,
                "observations_fail": g_fail,
            }
            group_views.append(g_entry)
            if s_out == "fail" and s_fresh:
                fail_groups.append(g_entry)
            elif s_out == "ok" and s_fresh:
                ok_groups.append(g_entry)

        quorum_fail = _shared_window(fail_groups, interval_s, now)
        quorum_ok = _shared_window(ok_groups, interval_s, now)
        failing_isps = {g["isp"] for g in fail_groups}
        isp_limited = bool(
            quorum_fail
            and len(fail_groups) >= MIN_INDEPENDENT_GROUPS
            and len(failing_isps) == 1
            and any(g["isp"] not in failing_isps for g in ok_groups)
        )

        if meta["path"] != "plain" and quorum_fail:
            any_quorum_fail = True

        incident_key = f"{tid}|{meta['check']}|{meta['path']}"
        summary = {
            "target_id": tid,
            "fail_groups": [g["group"] for g in fail_groups],
            "ok_groups": [g["group"] for g in ok_groups],
            "isp_limited": isp_limited,
        }
        if update_incidents and meta["path"] != "plain":
            if quorum_fail:
                storage.upsert_incident(
                    incident_key=incident_key,
                    target_id=tid,
                    check_type=meta["check"],
                    path=meta["path"],
                    isp_limited=isp_limited,
                    summary=summary,
                    now=now,
                )
            elif quorum_ok and incident_key in open_incidents_map:
                storage.close_incident(open_incidents_map[incident_key]["id"], summary, now)

        total_obs = ok_total + fail_total
        checks_out.append(
            {
                "target_id": tid,
                "check": meta["check"],
                "path": meta["path"],
                "interval_s": interval_s,
                "ok_observations": ok_total,
                "fail_observations": fail_total,
                "success_ratio": (ok_total / total_obs) if total_obs else None,
                "ok_groups": len(ok_groups),
                "fail_groups": len(fail_groups),
                "quorum_ok": quorum_ok,
                "quorum_fail": quorum_fail,
                "isp_limited": isp_limited,
                "groups": [
                    {k: v for k, v in g.items() if k != "latest_ts"} for g in group_views
                ],
            }
        )

    open_incidents = storage.get_open_incidents()
    if len(active_groups) < MIN_INDEPENDENT_GROUPS:
        service_state = "unknown"
        confidence = "none" if not active_groups else "low"
    elif any_quorum_fail or open_incidents:
        service_state = "degraded"
        confidence = "high"
    else:
        service_state = "ok"
        confidence = "high"

    return {
        "generated_at": isoformat(now),
        "service_state": service_state,
        "confidence": confidence,
        "active_groups_count": len(active_groups),
        "groups_total": len(all_groups),
        "sensors": sensor_views,
        "checks": checks_out,
        "open_incidents": [
            {
                "id": inc["id"],
                "incident_key": inc["incident_key"],
                "target_id": inc["target_id"],
                "state": inc["state"],
                "opened_at": inc["opened_at"],
                "isp_limited": bool(inc["isp_limited"]),
                "summary": json.loads(inc["summary_json"] or "{}"),
            }
            for inc in open_incidents
        ],
    }
