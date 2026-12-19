"""Main loop of the sensor agent.

Responsibilities (contract v1):

* a fresh ``boot_id`` (UUID) per process start and a monotonically growing
  ``cycle_id`` shared by a test and its controls;
* fetch ``/v1/config`` at start, every 15 minutes and whenever the heartbeat
  reports a different ``config_rev``; an invalid revision is rejected whole;
* heartbeat every ``heartbeat_s`` (30 s by default) carrying boot_id, sent_at,
  config_rev, agent_version, arch and network_mode;
* run tasks on their interval, handle ``recheck_ids`` (out-of-schedule runs
  still respect rate limits and the traffic budget);
* stop tasks when ``expires_at`` has passed or hub answered 401/403;
* drain the durable on-disk result queue (heartbeats are never queued).
"""

from __future__ import annotations

import logging
import os
import platform
import signal
import sys
import threading
import time
import uuid
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .checks import (
    BUDGET_FILE_NAME,
    CheckContext,
    CheckResult,
    TrafficBudget,
    interface_ipv4,
    run_task_check,
)
from .config import (
    ConfigError,
    LocalConfig,
    RemoteConfig,
    Task,
    load_local_config,
    parse_rfc3339,
    parse_remote_config,
)
from .queue import ResultQueue
from .transport import (
    AuthError,
    Backoff,
    ConflictError,
    InvalidRecordError,
    HubClient,
    ProtocolError,
    RateLimited,
    ServerUnavailable,
    TransportError,
)

LOG = logging.getLogger("sensor_agent")

CONFIG_REFRESH_S = 15 * 60
CONFIG_STALE_RETRY_S = 60.0
#: A 304 does not extend expires_at (contract), so close to expiry the agent
#: asks for a full 200 again even when the cached ETag still matches.
CONFIG_EXPIRY_MARGIN_S = 2 * 3600
AUTH_RETRY_S = 60.0
DRAIN_BATCH = 10
RECHECK_MIN_GAP_S = 10.0
RECHECK_MAX_PER_MINUTE = 6
CONTROL_MIN_GAP_S = 5.0
MAX_TASKS_PER_LOOP = 4
LOOP_TICK_S = 0.5
DEFAULT_HEARTBEAT_S = 30
MIN_BUDGET_RESERVE = 1024
QUEUE_STATS_EVERY_S = 300.0
CLOCK_SKEW_WARN_S = 120.0


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def format_rfc3339(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _arch() -> str:
    machine = platform.machine().lower()
    return {"x86_64": "amd64", "aarch64": "arm64", "armv7l": "arm"}.get(
        machine, machine
    )


class SensorRunner:
    def __init__(self, local: LocalConfig) -> None:
        self.local = local
        self.boot_id = str(uuid.uuid4())
        self.cycle_seq = 0

        local.state_dir.mkdir(parents=True, exist_ok=True)
        self.queue = ResultQueue(local.state_dir)
        self.budget = TrafficBudget(
            0, local.state_dir / BUDGET_FILE_NAME
        )  # real limit arrives with the first config
        self.client = HubClient(
            local.hub_urls,
            local.sensor_token,
            timeout=local.request_timeout_s,
            agent_version=local.agent_version,
        )

        bind_ip = (
            interface_ipv4(local.bind_interface) if local.bind_interface else None
        )
        if local.bind_interface and bind_ip is None:
            LOG.warning(
                "BIND_INTERFACE %s has no IPv4 address; checks use the default route",
                local.bind_interface,
            )
        if local.network_mode == "bridge" and local.bind_interface:
            LOG.warning(
                "BIND_INTERFACE inside a bridge network namespace may not be reachable;"
                " use host networking for reliable plain-path confirmation"
            )
        self.checks_ctx = CheckContext(
            network_mode=local.network_mode,
            bind_interface=local.bind_interface,
            bind_ip=bind_ip,
            port_range_start=local.port_range_start,
            budget=self.budget,
            profiles={},
            tmp_dir=Path(os.environ.get("TMPDIR") or "/tmp"),
            xray_bin=os.environ.get("XRAY_BIN") or None,
            hysteria_bin=os.environ.get("HYSTERIA_BIN") or None,
            agent_version=local.agent_version,
        )

        self.config: RemoteConfig | None = None
        self.etag: str | None = None
        self._expired_rev: str | None = None
        self._budget_warn_at = 0.0
        self._queue_stats_at = 0.0

        self.next_config_fetch = 0.0
        self.next_heartbeat = 0.0
        self.next_drain = 0.0
        self.auth_blocked = False
        self.recheck_pending: set[str] = set()
        self.task_next: dict[str, float] = {}
        self.task_runs: dict[str, deque[float]] = {}
        self.control_results: dict[str, CheckResult] = {}

        self.config_attempts = 0
        self.heartbeat_attempts = 0
        self.drain_attempts = 0
        self.config_backoff = Backoff()
        self.heartbeat_backoff = Backoff()
        self.drain_backoff = Backoff()

        self._stop = threading.Event()

    # -- lifecycle ----------------------------------------------------------

    def request_stop(self, *_args: Any) -> None:
        self._stop.set()

    def run(self) -> int:
        LOG.info(
            "sensor starting: boot_id=%s version=%s mode=%s bind_interface=%s",
            self.boot_id,
            self.local.agent_version,
            self.local.network_mode,
            self.local.bind_interface or "-",
        )
        if self.local.uses_plain_http:
            LOG.warning("HUB_URLS contains plain http:// - use HTTPS in production")
        while not self._stop.is_set():
            now = time.monotonic()
            try:
                self._maybe_fetch_config(now)
                self._maybe_heartbeat(now)
                self._run_due_tasks(now)
                self._drain_queue(now)
                self._maybe_log_queue_stats(now)
            except Exception:  # noqa: BLE001 - keep the sensor alive
                LOG.exception("unexpected error in the main loop")
                self._stop.wait(5.0)
                continue
            self._stop.wait(LOOP_TICK_S)
        self.queue.close()
        LOG.info("sensor stopped: boot_id=%s", self.boot_id)
        return 0

    # -- access state -------------------------------------------------------

    def _on_auth_error(self, where: str) -> None:
        if not self.auth_blocked:
            LOG.error(
                "hub denied access (%s): tasks stop until the token is renewed",
                where,
            )
        self.auth_blocked = True

    def _on_access_ok(self) -> None:
        if self.auth_blocked:
            LOG.info("hub access restored")
        self.auth_blocked = False

    # -- configuration ------------------------------------------------------

    def _config_etag(self) -> str | None:
        """ETag for the next GET /v1/config, or None to force a full 200.

        A 304 keeps the previous revision *and its expiry*, so an agent that
        restarts with a cached ETag could otherwise keep an expiring (or
        already expired) revision forever.  Close to expiry we therefore omit
        ``If-None-Match`` and let hub send a fresh 200 with a renewed
        ``expires_at`` even when ``config_rev`` did not change.
        """

        config = self.config
        if config is None or self.etag is None:
            return None
        moment = utc_now()
        if config.is_expired(moment):
            return None
        if (config.expires_at - moment).total_seconds() < CONFIG_EXPIRY_MARGIN_S:
            return None
        return self.etag

    def _maybe_fetch_config(self, now: float) -> None:
        if now < self.next_config_fetch:
            return
        try:
            response = self.client.get_config(self._config_etag())
        except RateLimited as exc:
            self.next_config_fetch = now + exc.retry_after_s
            return
        except AuthError:
            self._on_auth_error("config")
            self.next_config_fetch = now + AUTH_RETRY_S
            return
        except (ServerUnavailable, ProtocolError, TransportError) as exc:
            delay = self.config_backoff.delay(self.config_attempts)
            self.config_attempts += 1
            LOG.warning(
                "config fetch failed (%s), retrying in %.0fs", exc, delay
            )
            self.next_config_fetch = now + delay
            return

        self.config_attempts = 0
        self.next_config_fetch = now + CONFIG_REFRESH_S
        self._on_access_ok()
        if response.not_modified:
            LOG.debug("config unchanged (304)")
            if self.config is not None and self.config.is_expired():
                # Tasks are stopped until a new revision arrives; retry
                # sooner than the regular 15-minute refresh.
                self.next_config_fetch = now + CONFIG_STALE_RETRY_S
            return
        try:
            parsed = parse_remote_config(response.body or b"")
        except ConfigError as exc:
            # The whole update is rejected; the previous revision keeps running.
            # The ETag is not advanced, so the same body is fetched again.
            LOG.error("hub config rejected: %s", exc)
            return
        self.etag = response.etag or None
        self._apply_config(parsed)

    def _apply_config(self, new: RemoteConfig) -> None:
        previous = self.config
        self.config = new
        self.checks_ctx.profiles = dict(new.profiles)
        self.budget.update_limit(new.traffic_limit_bytes_day)

        if previous is not None and previous.config_rev == new.config_rev:
            # The revision is immutable, but a 200 may still carry a renewed
            # expires_at (we asked without an ETag).  self.config was already
            # replaced above; make sure stopped tasks resume and a later
            # expiry is reported again.
            self._expired_rev = None
            if previous.expires_at != new.expires_at:
                LOG.info(
                    "config %s renewed: expires %s",
                    new.config_rev,
                    format_rfc3339(new.expires_at),
                )
            return
        LOG.info(
            "config %s applied: %d tasks, expires %s, heartbeat %ss, daily traffic %d B",
            new.config_rev,
            len(new.tasks),
            format_rfc3339(new.expires_at),
            new.heartbeat_s,
            new.traffic_limit_bytes_day,
        )
        now = time.monotonic()
        for index, task_id in enumerate(new.tasks):
            if task_id not in self.task_next:
                # Stagger the first run so a new revision does not fire all
                # tasks at once.
                self.task_next[task_id] = now + min(index * 0.5, 10.0)
        for task_id in list(self.task_next):
            if task_id not in new.tasks:
                del self.task_next[task_id]
        for task_id in list(self.task_runs):
            if task_id not in new.tasks:
                del self.task_runs[task_id]
        for task_id in list(self.control_results):
            if task_id not in new.tasks:
                del self.control_results[task_id]
        self.recheck_pending &= set(new.tasks)
        self._expired_rev = None
        self.next_heartbeat = now  # confirm the new revision quickly

    # -- heartbeat ----------------------------------------------------------

    def _maybe_heartbeat(self, now: float) -> None:
        if self.auth_blocked or now < self.next_heartbeat:
            return
        config = self.config
        interval = config.heartbeat_s if config is not None else DEFAULT_HEARTBEAT_S
        sent_at = utc_now()
        payload = {
            "boot_id": self.boot_id,
            "sent_at": format_rfc3339(sent_at),
            "config_rev": config.config_rev if config is not None else None,
            "agent_version": self.local.agent_version,
            "arch": _arch(),
            "network_mode": self.local.network_mode,
        }
        try:
            data = self.client.post_heartbeat(payload)
        except RateLimited as exc:
            self.next_heartbeat = now + exc.retry_after_s
            return
        except AuthError:
            self._on_auth_error("heartbeat")
            self.next_heartbeat = now + AUTH_RETRY_S
            return
        except InvalidRecordError:
            LOG.error("hub rejected the heartbeat payload (400/422)")
            self.next_heartbeat = now + interval
            return
        except (ServerUnavailable, ProtocolError, TransportError) as exc:
            delay = self.heartbeat_backoff.delay(self.heartbeat_attempts)
            self.heartbeat_attempts += 1
            LOG.warning(
                "heartbeat failed (%s), retrying in %.0fs", exc, delay
            )
            self.next_heartbeat = now + delay
            return

        self.heartbeat_attempts = 0
        self.next_heartbeat = now + interval
        self._on_access_ok()
        self._check_clock_skew(data.get("server_time"), sent_at)

        remote_rev = data.get("config_rev")
        if remote_rev and (config is None or remote_rev != config.config_rev):
            LOG.info("heartbeat reports config revision %s, refetching", remote_rev)
            self.next_config_fetch = 0.0
        for task_id in data.get("recheck_ids") or []:
            if config is not None and task_id in config.tasks:
                self.recheck_pending.add(task_id)

    def _check_clock_skew(self, server_time: Any, sent_at: datetime) -> None:
        if not isinstance(server_time, str):
            return
        try:
            remote = parse_rfc3339(server_time)
        except ConfigError:
            return
        skew = abs((remote - sent_at).total_seconds())
        if skew > CLOCK_SKEW_WARN_S:
            LOG.warning(
                "local clock differs from the hub by %.0fs; measurements may not vote",
                skew,
            )

    # -- tasks --------------------------------------------------------------

    def _rate_limited(self, task: Task, now: float) -> bool:
        runs = self.task_runs.get(task.task_id)
        if not runs:
            return False
        if task.task_id in self.recheck_pending:
            if now - runs[-1] < RECHECK_MIN_GAP_S:
                return True
            recent = sum(1 for moment in runs if now - moment < 60.0)
            return recent >= RECHECK_MAX_PER_MINUTE
        return False

    def _note_run(self, task_id: str, now: float) -> None:
        runs = self.task_runs.setdefault(task_id, deque(maxlen=64))
        runs.append(now)
        while runs and now - runs[0] > 120.0:
            runs.popleft()

    def _run_due_tasks(self, now: float) -> None:
        config = self.config
        if config is None or self.auth_blocked:
            return
        if config.is_expired():
            if self._expired_rev != config.config_rev:
                LOG.warning(
                    "config %s expired at %s: tasks stopped until a new revision",
                    config.config_rev,
                    format_rfc3339(config.expires_at),
                )
                self._expired_rev = config.config_rev
            return
        self._expired_rev = None

        remaining = self.budget.remaining()
        if remaining <= MIN_BUDGET_RESERVE:
            if now >= self._budget_warn_at:
                LOG.warning(
                    "daily traffic budget nearly exhausted (%d B left); checks paused",
                    remaining,
                )
                self._budget_warn_at = now + QUEUE_STATS_EVERY_S
            return

        due: list[tuple[tuple[int, float], Task]] = []
        for task_id, task in config.tasks.items():
            scheduled = self.task_next.get(task_id, 0.0)
            if task_id in self.recheck_pending:
                # Out-of-schedule rechecks go first, then normal schedule.
                due.append(((0, scheduled), task))
            elif now >= scheduled:
                due.append(((1, scheduled), task))
        due.sort(key=lambda pair: pair[0])

        executed = 0
        for _key, task in due:
            if executed >= MAX_TASKS_PER_LOOP:
                break
            if self._rate_limited(task, now):
                continue
            self._execute_task(task, config)
            executed += 1
            # Long checks (speed, MTU, profile startup) must not delay the
            # heartbeat past hub's staleness threshold.
            self._maybe_heartbeat(time.monotonic())

    def _execute_task(self, task: Task, config: RemoteConfig) -> None:
        cycle_id = str(self._next_cycle())
        self.recheck_pending.discard(task.task_id)

        missing_control = False
        failed_control = False
        for control_id in task.control_ids:
            control = config.tasks.get(control_id)
            if control is None:
                missing_control = True
                continue
            now = time.monotonic()
            runs = self.task_runs.get(control_id)
            if runs and now - runs[-1] < CONTROL_MIN_GAP_S:
                # A control measured moments ago is still fresh; emit its result
                # under the current cycle_id so hub can pair the test with all
                # controls of the same cycle per docs/ARCHITECTURE.md.
                cached = self.control_results.get(control_id)
                if cached is not None:
                    self._enqueue(control, config, cycle_id, cached)
                    if cached.outcome != "ok":
                        failed_control = True
                    continue
            result = self._run_one(control, config, cycle_id)
            self.control_results[control_id] = result
            if result.outcome != "ok":
                failed_control = True

        if missing_control or failed_control:
            # A broken control invalidates the test: report it without
            # spending traffic on a measurement that cannot vote.
            reason = "missing_control" if missing_control else "control_failed"
            self._enqueue(
                task,
                config,
                cycle_id,
                CheckResult("skipped", reason, {"duration_ms": 0.0}),
            )
            now = time.monotonic()
            self._note_run(task.task_id, now)
            self.task_next[task.task_id] = now + task.interval_s
            return

        self._run_one(task, config, cycle_id)

    def _run_one(
        self, task: Task, config: RemoteConfig, cycle_id: str
    ) -> CheckResult:
        result = run_task_check(task, self.checks_ctx)
        now = time.monotonic()
        self._note_run(task.task_id, now)
        self.task_next[task.task_id] = now + task.interval_s
        self._enqueue(task, config, cycle_id, result)
        return result

    def _next_cycle(self) -> int:
        self.cycle_seq += 1
        return self.cycle_seq

    def _enqueue(
        self,
        task: Task,
        config: RemoteConfig,
        cycle_id: str,
        result: CheckResult,
    ) -> None:
        payload = {
            "result_id": str(uuid.uuid4()),
            "boot_id": self.boot_id,
            "cycle_id": cycle_id,
            "config_rev": config.config_rev,
            "task_id": task.task_id,
            "measured_at": format_rfc3339(utc_now()),
            "outcome": result.outcome,
            "reason": result.reason,
            "metrics": dict(result.metrics),
        }
        try:
            self.queue.enqueue(payload)
        except (ValueError, OSError) as exc:
            LOG.error("cannot queue result for %s: %s", task.task_id, exc)

    # -- result delivery ----------------------------------------------------

    def _drain_queue(self, now: float) -> None:
        if self.auth_blocked or now < self.next_drain:
            return
        items = self.queue.peek(DRAIN_BATCH)
        if not items:
            return
        for item in items:
            try:
                data = self.client.post_result(item.payload)
            except RateLimited as exc:
                self.next_drain = time.monotonic() + exc.retry_after_s
                return
            except AuthError:
                self._on_auth_error("results")
                return
            except ConflictError:
                LOG.warning("result %s isolated after 409", item.result_id)
                self.queue.mark_isolated(item.result_id)
                continue
            except InvalidRecordError:
                LOG.error("result %s rejected by the hub (400/422), dropped", item.result_id)
                self.queue.drop(item.result_id, error="400/422")
                continue
            except (ServerUnavailable, ProtocolError, TransportError) as exc:
                delay = self.drain_backoff.delay(self.drain_attempts)
                self.drain_attempts += 1
                self.next_drain = time.monotonic() + delay
                LOG.warning(
                    "result delivery failed (%s), retrying in %.0fs", exc, delay
                )
                return
            else:
                self.queue.ack([item.result_id])
                LOG.debug("result %s delivered: %s", item.result_id, data.get("status"))
        self.drain_attempts = 0

    def _maybe_log_queue_stats(self, now: float) -> None:
        if now < self._queue_stats_at:
            return
        self._queue_stats_at = now + QUEUE_STATS_EVERY_S
        stats = self.queue.stats()
        if stats.dropped_count or stats.isolated:
            LOG.info(
                "result queue: %d items, %d B, %d isolated, %d dropped in total",
                stats.items,
                stats.bytes,
                stats.isolated,
                stats.dropped_count,
            )


def _configure_logging() -> None:
    level_name = (os.environ.get("LOG_LEVEL") or "INFO").upper()
    level = getattr(logging, level_name, None)
    if not isinstance(level, int):
        level = logging.INFO
    logging.basicConfig(
        level=level,
        format="%(asctime)sZ %(levelname)s %(name)s %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
        stream=sys.stderr,
    )


def main(argv: list[str] | None = None) -> int:
    del argv
    _configure_logging()
    try:
        local = load_local_config()
    except ConfigError as exc:
        LOG.error("configuration error: %s", exc)
        return 2
    try:
        runner = SensorRunner(local)
    except OSError as exc:
        LOG.error("cannot initialize state in %s: %s", local.state_dir, exc)
        return 2
    signal.signal(signal.SIGTERM, runner.request_stop)
    signal.signal(signal.SIGINT, runner.request_stop)
    return runner.run()


if __name__ == "__main__":
    raise SystemExit(main())
