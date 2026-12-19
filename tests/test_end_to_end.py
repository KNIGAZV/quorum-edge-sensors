"""End-to-end integration tests: real sensor_agent client/runner against hub.server."""

from __future__ import annotations

import datetime as dt
import json
import sys
import threading
import time
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "agent"))

from hub.quorum import evaluate_quorum  # noqa: E402
from hub.server import make_handler  # noqa: E402
from hub.storage import HubStorage, isoformat, utcnow  # noqa: E402
from sensor_agent.checks import CheckResult  # noqa: E402
from sensor_agent.config import load_local_config, parse_remote_config  # noqa: E402
from sensor_agent.runner import SensorRunner  # noqa: E402
from sensor_agent.transport import HubClient  # noqa: E402


def test_real_agent_runner_end_to_end_with_hub(tmp_path: Path) -> None:
    st = HubStorage(":memory:")
    _, token = st.register_sensor(
        "edge-e2e", isp="isp-a", independence_group="grp-e2e", group_verified=True
    )
    srv = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(st))
    port = srv.server_address[1]
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    try:
        base = f"http://127.0.0.1:{port}"
        tok_file = tmp_path / "token"
        tok_file.write_text(token, encoding="utf-8")
        local = load_local_config(
            {
                "SENSOR_TOKEN_FILE": str(tok_file),
                "STATE_DIR": str(tmp_path),
                "HUB_URLS": base,
                "NETWORK_MODE": "host",
            }
        )
        runner = SensorRunner(local)
        try:
            # 1. Fetch & strictly parse config from hub
            cfg_resp = runner.client.get_config()
            assert not cfg_resp.not_modified
            assert cfg_resp.etag is not None
            remote = parse_remote_config(json.loads(cfg_resp.body))
            runner._remote = remote

            # 2. Second fetch with ETag returns 304 Not Modified
            cfg_304 = runner.client.get_config(etag=cfg_resp.etag)
            assert cfg_304.not_modified

            # 3. Heartbeat succeeds and returns recheck_ids
            hb = runner.client.post_heartbeat(
                {"boot_id": runner.boot_id, "agent_version": "0.1.0", "config_rev": remote.config_rev}
            )
            assert hb["config_rev"] == remote.config_rev
            assert hb["recheck_ids"] == []

            # 4. Real runner._enqueue + _drain_queue delivers result and hub accepts it
            task = next(iter(remote.tasks.values()))
            result = CheckResult(outcome="ok", reason=None, metrics={"duration_ms": 12.3})
            runner._enqueue(task, config=remote, cycle_id=1, result=result)
            assert len(runner.queue.peek(limit=10)) == 1

            runner._drain_queue(time.monotonic())
            assert len(runner.queue.peek(limit=10)) == 0

            # 5. Hub recorded the result and incremented warmup_ok_count
            snap = evaluate_quorum(st, utcnow())
            sensor_view = next(s for s in snap["sensors"] if s["sensor"] == "edge-e2e")
            assert sensor_view["warmup_ok_count"] == 1
        finally:
            runner.queue.close()
    finally:
        srv.shutdown()
        srv.server_close()
        st.close()


def test_config_etag_stays_stable_after_half_ttl_renewal() -> None:
    st = HubStorage(":memory:")
    sensor, _ = st.register_sensor("edge-ttl", isp="isp-a", independence_group="grp-ttl")
    future = utcnow() + dt.timedelta(hours=13)
    e1, c1 = st.build_sensor_config(sensor, now=future)
    e2, c2 = st.build_sensor_config(sensor, now=future + dt.timedelta(seconds=5))
    assert e1 == e2
    assert c1["expires_at"] == c2["expires_at"]
    st.close()


def test_same_isp_ok_group_does_not_mark_isp_limited() -> None:
    from tests.test_quorum_hub import _make_config, _submit_cycle, _warm_sensor

    now = dt.datetime(2026, 6, 1, 12, 0, 0, tzinfo=dt.timezone.utc)
    st = HubStorage(":memory:")
    st.set_active_config(_make_config(now))
    _warm_sensor(st, "s1", isp="isp-a", group="grp-a1", boot_id="b1", base_time=now)
    _warm_sensor(st, "s2", isp="isp-a", group="grp-a2", boot_id="b2", base_time=now)
    _warm_sensor(st, "s3", isp="isp-a", group="grp-a3", boot_id="b3", base_time=now)
    for c, off in [(10, -60), (11, -5)]:
        t = now + dt.timedelta(seconds=off)
        _submit_cycle(st, "s1", "b1", c, t, svc_outcome="fail")
        _submit_cycle(st, "s2", "b2", c, t, svc_outcome="fail")
        _submit_cycle(st, "s3", "b3", c, t, svc_outcome="ok")

    snap = evaluate_quorum(st, now)
    assert len(snap["open_incidents"]) == 1
    assert snap["open_incidents"][0]["isp_limited"] is False
    st.close()
