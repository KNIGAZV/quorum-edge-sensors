"""Tests for the standalone quorum hub, incident lifecycle, and HTTP/Prometheus API."""

from __future__ import annotations

import datetime as dt
import json
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

from hub.prometheus import render_prometheus
from hub.quorum import evaluate_quorum
from hub.server import make_handler
from hub.storage import HubStorage, isoformat


def _make_config(now: dt.datetime) -> dict:
    return {
        "config_rev": "r1",
        "expires_at": isoformat(now + dt.timedelta(hours=24)),
        "heartbeat_s": 30,
        "traffic_limit_bytes_day": 524_288_000,
        "profiles": {},
        "tasks": [
            {
                "task_id": "ctl-https-plain",
                "target_id": "https-public",
                "target": "https://example.com",
                "check": "https",
                "path": "plain",
                "profile_id": None,
                "interval_s": 60,
                "timeout_s": 10,
                "control_ids": [],
            },
            {
                "task_id": "svc-https",
                "target_id": "service-https",
                "target": "https://service.example.com",
                "check": "https",
                "path": "effective",
                "profile_id": "primary",
                "interval_s": 60,
                "timeout_s": 10,
                "control_ids": ["ctl-https-plain"],
            },
        ],
    }


def _warm_sensor(
    st: HubStorage,
    sensor_id: str,
    *,
    isp: str,
    group: str,
    boot_id: str,
    base_time: dt.datetime,
    net_type: str = "wired",
) -> str:
    _, token = st.register_sensor(
        sensor_id,
        isp=isp,
        net_type=net_type,
        independence_group=group,
        group_verified=True,
    )
    t_boot = base_time - dt.timedelta(minutes=10)
    st.record_heartbeat(sensor_id, boot_id=boot_id, now=t_boot)
    for idx in range(3):
        st.record_result(
            sensor_id,
            {
                "result_id": f"{sensor_id}-warm-{idx}",
                "boot_id": boot_id,
                "cycle_id": idx + 1,
                "config_rev": "r1",
                "task_id": "ctl-https-plain",
                "target_id": "https-public",
                "check": "https",
                "path": "plain",
                "measured_at": isoformat(t_boot + dt.timedelta(seconds=30 * idx)),
                "outcome": "ok",
            },
            now=t_boot + dt.timedelta(seconds=30 * idx),
        )
    st.record_heartbeat(sensor_id, boot_id=boot_id, now=base_time)
    return token


def _submit_cycle(
    st: HubStorage,
    sensor_id: str,
    boot_id: str,
    cycle_id: int,
    ts: dt.datetime,
    *,
    plain_outcome: str = "ok",
    svc_outcome: str = "ok",
) -> None:
    st.record_result(
        sensor_id,
        {
            "result_id": f"{sensor_id}-c{cycle_id}-plain",
            "boot_id": boot_id,
            "cycle_id": cycle_id,
            "config_rev": "r1",
            "task_id": "ctl-https-plain",
            "target_id": "https-public",
            "check": "https",
            "path": "plain",
            "measured_at": isoformat(ts),
            "outcome": plain_outcome,
        },
        now=ts,
    )
    st.record_result(
        sensor_id,
        {
            "result_id": f"{sensor_id}-c{cycle_id}-svc",
            "boot_id": boot_id,
            "cycle_id": cycle_id,
            "config_rev": "r1",
            "task_id": "svc-https",
            "target_id": "service-https",
            "check": "https",
            "path": "effective",
            "measured_at": isoformat(ts),
            "outcome": svc_outcome,
        },
        now=ts,
    )


def test_single_group_failure_never_opens_incident() -> None:
    now = dt.datetime(2026, 6, 1, 12, 0, 0, tzinfo=dt.timezone.utc)
    st = HubStorage(":memory:")
    st.set_active_config(_make_config(now))
    _warm_sensor(st, "s1", isp="isp-a", group="grp-a", boot_id="b1", base_time=now)
    _warm_sensor(st, "s2", isp="isp-b", group="grp-b", boot_id="b2", base_time=now)

    # s1 fails twice, s2 stays ok -> no quorum incident
    for c, offset in [(10, -60), (11, -5)]:
        _submit_cycle(st, "s1", "b1", c, now + dt.timedelta(seconds=offset), svc_outcome="fail")
        _submit_cycle(st, "s2", "b2", c, now + dt.timedelta(seconds=offset), svc_outcome="ok")

    snap = evaluate_quorum(st, now)
    assert snap["service_state"] == "ok"
    assert snap["active_groups_count"] == 2
    assert snap["open_incidents"] == []


def test_two_groups_open_and_close_incident() -> None:
    now = dt.datetime(2026, 6, 1, 12, 0, 0, tzinfo=dt.timezone.utc)
    st = HubStorage(":memory:")
    st.set_active_config(_make_config(now))
    _warm_sensor(st, "s1", isp="isp-a", group="grp-a", boot_id="b1", base_time=now)
    _warm_sensor(st, "s2", isp="isp-b", group="grp-b", boot_id="b2", base_time=now)

    for c, offset in [(10, -60), (11, -5)]:
        _submit_cycle(st, "s1", "b1", c, now + dt.timedelta(seconds=offset), svc_outcome="fail")
        _submit_cycle(st, "s2", "b2", c, now + dt.timedelta(seconds=offset), svc_outcome="fail")

    snap_fail = evaluate_quorum(st, now)
    assert snap_fail["service_state"] == "degraded"
    assert len(snap_fail["open_incidents"]) == 1
    assert snap_fail["open_incidents"][0]["isp_limited"] is False

    # Recover both groups with 2 consecutive ok cycles
    t_rec = now + dt.timedelta(minutes=2)
    st.record_heartbeat("s1", boot_id="b1", now=t_rec)
    st.record_heartbeat("s2", boot_id="b2", now=t_rec)
    for c, offset in [(12, -50), (13, -5)]:
        _submit_cycle(st, "s1", "b1", c, t_rec + dt.timedelta(seconds=offset), svc_outcome="ok")
        _submit_cycle(st, "s2", "b2", c, t_rec + dt.timedelta(seconds=offset), svc_outcome="ok")

    snap_ok = evaluate_quorum(st, t_rec)
    assert snap_ok["service_state"] == "ok"
    assert snap_ok["open_incidents"] == []


def test_plain_control_failure_gates_service_failure() -> None:
    now = dt.datetime(2026, 6, 1, 12, 0, 0, tzinfo=dt.timezone.utc)
    st = HubStorage(":memory:")
    st.set_active_config(_make_config(now))
    _warm_sensor(st, "s1", isp="isp-a", group="grp-a", boot_id="b1", base_time=now)
    _warm_sensor(st, "s2", isp="isp-b", group="grp-b", boot_id="b2", base_time=now)

    # Both sensors lose plain internet -> service failures must not trigger quorum incident
    for c, offset in [(10, -60), (11, -5)]:
        _submit_cycle(
            st, "s1", "b1", c, now + dt.timedelta(seconds=offset),
            plain_outcome="fail", svc_outcome="fail",
        )
        _submit_cycle(
            st, "s2", "b2", c, now + dt.timedelta(seconds=offset),
            plain_outcome="fail", svc_outcome="fail",
        )

    snap = evaluate_quorum(st, now)
    assert snap["service_state"] == "ok"
    assert snap["open_incidents"] == []


def test_isp_limited_detection() -> None:
    now = dt.datetime(2026, 6, 1, 12, 0, 0, tzinfo=dt.timezone.utc)
    st = HubStorage(":memory:")
    st.set_active_config(_make_config(now))
    _warm_sensor(st, "s1", isp="isp-a", group="grp-a1", boot_id="b1", base_time=now)
    _warm_sensor(st, "s2", isp="isp-a", group="grp-a2", boot_id="b2", base_time=now, net_type="mobile")
    _warm_sensor(st, "s3", isp="isp-b", group="grp-b1", boot_id="b3", base_time=now)

    for c, offset in [(10, -60), (11, -5)]:
        _submit_cycle(st, "s1", "b1", c, now + dt.timedelta(seconds=offset), svc_outcome="fail")
        _submit_cycle(st, "s2", "b2", c, now + dt.timedelta(seconds=offset), svc_outcome="fail")
        _submit_cycle(st, "s3", "b3", c, now + dt.timedelta(seconds=offset), svc_outcome="ok")

    snap = evaluate_quorum(st, now)
    assert len(snap["open_incidents"]) == 1
    assert snap["open_incidents"][0]["isp_limited"] is True

    prom = render_prometheus(snap)
    assert 'edge_sensor_service_state{state="degraded"} 1' in prom
    assert 'edge_sensor_up{sensor="s2",isp="isp-a",net_type="mobile",state="online"} 1' in prom


def test_http_server_control_plane_and_metrics() -> None:
    st = HubStorage(":memory:")
    _, token = st.register_sensor("edge-1", isp="isp-a", independence_group="grp-1")
    srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(st))
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{port}"
        headers = {"Authorization": f"Bearer {token}"}

        # 1. Config + ETag / 304
        req = urllib.request.Request(f"{base}/v1/config", headers=headers)
        with urllib.request.urlopen(req, timeout=5) as resp:
            assert resp.status == 200
            etag = resp.headers["ETag"]
            cfg = json.loads(resp.read())
            assert cfg["config_rev"] == "r1"

        req304 = urllib.request.Request(
            f"{base}/v1/config", headers={**headers, "If-None-Match": etag}
        )
        try:
            urllib.request.urlopen(req304, timeout=5)
            raise AssertionError("expected 304 Not Modified")
        except urllib.error.HTTPError as exc:
            assert exc.code == 304

        # 2. Heartbeat
        hb_req = urllib.request.Request(
            f"{base}/v1/heartbeat",
            data=json.dumps({"boot_id": "boot-1", "agent_version": "0.1.0"}).encode(),
            headers={**headers, "Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(hb_req, timeout=5) as resp:
            assert resp.status == 200
            hb = json.loads(resp.read())
            assert hb["config_rev"] == "r1"

        # 3. Result idempotency and 409 conflict
        rec = {
            "result_id": "res-1",
            "boot_id": "boot-1",
            "cycle_id": 1,
            "config_rev": "r1",
            "task_id": "ctl-https-plain",
            "target_id": "https-public",
            "check": "https",
            "path": "plain",
            "measured_at": isoformat(dt.datetime.now(dt.timezone.utc)),
            "outcome": "ok",
        }
        for _ in range(2):
            r_req = urllib.request.Request(
                f"{base}/v1/results",
                data=json.dumps(rec).encode(),
                headers={**headers, "Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(r_req, timeout=5) as resp:
                assert resp.status == 200
                assert json.loads(resp.read())["result_id"] == "res-1"

        bad_rec = {**rec, "outcome": "fail"}
        conflict_req = urllib.request.Request(
            f"{base}/v1/results",
            data=json.dumps(bad_rec).encode(),
            headers={**headers, "Content-Type": "application/json"},
            method="POST",
        )
        try:
            urllib.request.urlopen(conflict_req, timeout=5)
            raise AssertionError("expected 409 Conflict")
        except urllib.error.HTTPError as exc:
            assert exc.code == 409

        # 4. Prometheus metrics endpoint
        with urllib.request.urlopen(f"{base}/metrics", timeout=5) as resp:
            assert resp.status == 200
            text = resp.read().decode("utf-8")
            assert "edge_sensor_service_state" in text
            assert 'sensor="edge-1"' in text
    finally:
        srv.shutdown()
        srv.server_close()
        st.close()
