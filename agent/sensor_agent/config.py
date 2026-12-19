"""Configuration of the sensor agent.

Two layers:

* :class:`LocalConfig` - what is configured on the box itself (token file,
  hub addresses, state directory, network mode, optional bind interface, port
  range start, agent version).  Read from environment variables; the token is
  read from the file named by ``SENSOR_TOKEN_FILE``.
* :class:`RemoteConfig` - what hub returns from ``GET /v1/config``.  It is
  validated strictly: one invalid field rejects the whole update, and the
  previous revision keeps running (see ``docs/ARCHITECTURE.md``).

Secrets never appear in ``repr()`` or in error messages.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlsplit

from . import __version__

DEFAULT_STATE_DIR = "/var/lib/edge-sensor"
DEFAULT_PORT_RANGE_START = 28900
PORT_RANGE_SIZE = 100
DEFAULT_HEARTBEAT_S = 30
MIN_HEARTBEAT_S = 5
MAX_HEARTBEAT_S = 300
MIN_TASK_INTERVAL_S = 10
MAX_TASK_INTERVAL_S = 86400
MAX_TASK_TIMEOUT_S = 300
MAX_HUB_URLS = 8
MAX_PROFILES = 100
MAX_TASKS = 1000
MAX_PROFILE_BYTES = 64 * 1024

NETWORK_MODES = ("host", "bridge")
ALLOWED_PATHS = ("plain", "primary", "reserve", "effective")
ALLOWED_CHECKS = frozenset(
    {
        "dns",
        "dns_tcp",
        "https",
        "udp",
        "plain_egress",
        "tcp",
        "subscription",
        "site",
        "udp_voice",
        "udp_video",
        "mtu",
        "speed",
        "vpn",
        "xhttp",
        "hysteria",
        "hysteria2",
        "voice",
        "video",
        "loss",
        "jitter",
    }
)

_REV_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_PROFILE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")
_VERSION_RE = re.compile(r"^[A-Za-z0-9._+-]{1,32}$")
_IFACE_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,15}$")
_RFC3339_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$"
)
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
_LOCAL_HOST_SUFFIXES = (".local", ".internal", ".localhost", ".home.arpa")
_LOCAL_HOSTS = frozenset({"localhost", "localhost.localdomain", "ip6-localhost"})


class ConfigError(ValueError):
    """Invalid local or remote configuration."""


# ---------------------------------------------------------------------------
# small validation helpers
# ---------------------------------------------------------------------------


def _as_mapping(value: Any, where: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ConfigError(f"{where}: expected an object")
    return value


def _require(mapping: Mapping[str, Any], key: str, where: str) -> Any:
    if key not in mapping:
        raise ConfigError(f"{where}: missing required field {key!r}")
    return mapping[key]


def _as_str(value: Any, where: str, *, max_len: int = 2048) -> str:
    if not isinstance(value, str):
        raise ConfigError(f"{where}: expected a string")
    if not value:
        raise ConfigError(f"{where}: must not be empty")
    if len(value) > max_len:
        raise ConfigError(f"{where}: too long (max {max_len})")
    return value


def _as_int(value: Any, where: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(f"{where}: expected an integer")
    if not minimum <= value <= maximum:
        raise ConfigError(f"{where}: out of range [{minimum}, {maximum}]")
    return value


def _as_id(value: Any, where: str, pattern: re.Pattern[str]) -> str:
    text = _as_str(value, where, max_len=128)
    if not pattern.match(text):
        raise ConfigError(f"{where}: invalid identifier")
    return text


def parse_rfc3339(value: Any, where: str = "timestamp") -> datetime:
    """Parse a strictly formatted RFC 3339 timestamp and normalize to UTC."""

    if not isinstance(value, str) or not _RFC3339_RE.match(value):
        raise ConfigError(f"{where}: expected an RFC 3339 timestamp")
    text = value[:-1] + "+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        raise ConfigError(f"{where}: invalid timestamp") from None
    if parsed.tzinfo is None:
        raise ConfigError(f"{where}: timestamp must carry a timezone")
    return parsed.astimezone(timezone.utc)


def _is_public_ip(value: Any) -> bool:
    return bool(value.is_global) and not value.is_multicast


def _literal_host(target: str) -> str | None:
    """Best-effort host extraction for a target string (no DNS is done here)."""

    if "://" in target:
        try:
            return urlsplit(target).hostname
        except ValueError:
            return None
    host = target.split("/", 1)[0]
    if host.startswith("["):  # [IPv6]:port
        end = host.find("]")
        return host[1:end] if end > 0 else None
    if host.count(":") == 1:  # host:port
        return host.rsplit(":", 1)[0]
    return host or None


def validate_target_syntax(target: Any, where: str) -> str:
    """Validate the shape of a task target.

    Full SSRF protection (DNS resolution, private ranges, redirects) happens at
    check time in :mod:`sensor_agent.checks`; here we only reject obvious junk
    and literal local addresses so a bad config is refused as a whole.
    """

    text = _as_str(target, where, max_len=2048).strip()
    if not text or text != target:
        raise ConfigError(f"{where}: must be a non-empty string without outer spaces")
    if _CONTROL_CHARS_RE.search(text) or any(ch.isspace() for ch in text):
        raise ConfigError(f"{where}: contains whitespace or control characters")
    host = _literal_host(text)
    if host:
        lowered = host.lower()
        if lowered in _LOCAL_HOSTS or lowered.endswith(_LOCAL_HOST_SUFFIXES):
            raise ConfigError(f"{where}: local host is not allowed")
        try:
            address = ipaddress.ip_address(lowered)
        except ValueError:
            pass  # a normal domain name: checked at run time
        else:
            if not _is_public_ip(address):
                raise ConfigError(f"{where}: non-public address is not allowed")
    return text


# ---------------------------------------------------------------------------
# local configuration
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class LocalConfig:
    """Parameters configured on the sensor box itself."""

    sensor_token: str = field(repr=False)
    hub_urls: tuple[str, ...]
    state_dir: Path
    network_mode: str = "host"
    bind_interface: str | None = None
    port_range_start: int = DEFAULT_PORT_RANGE_START
    agent_version: str = __version__
    request_timeout_s: float = 20.0
    token_file: str | None = None

    @property
    def port_range(self) -> range:
        return range(self.port_range_start, self.port_range_start + PORT_RANGE_SIZE)

    @property
    def uses_plain_http(self) -> bool:
        return any(url.startswith("http://") for url in self.hub_urls)


def _read_token(env: Mapping[str, str]) -> tuple[str, str | None]:
    path = (env.get("SENSOR_TOKEN_FILE") or "").strip()
    token_file: str | None = None
    if path:
        token_file = path
        try:
            raw = Path(path).read_text(encoding="utf-8")
        except OSError as exc:
            reason = exc.strerror or exc.__class__.__name__
            raise ConfigError(f"SENSOR_TOKEN_FILE: cannot read {path}: {reason}") from None
        token = raw.strip()
    else:
        token = (env.get("SENSOR_TOKEN") or "").strip()
    if not token:
        raise ConfigError(
            "sensor token is not configured: set SENSOR_TOKEN_FILE (preferred) or SENSOR_TOKEN"
        )
    if len(token) < 8 or len(token) > 4096:
        raise ConfigError("sensor token has an invalid length")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in token):
        raise ConfigError("sensor token contains whitespace or control characters")
    return token, token_file


def _parse_hub_urls(raw: str) -> tuple[str, ...]:
    parts = [part.strip().rstrip("/") for part in raw.split(",") if part.strip()]
    if not parts:
        raise ConfigError("HUB_URLS: at least one hub address is required")
    if len(parts) > MAX_HUB_URLS:
        raise ConfigError(f"HUB_URLS: too many addresses (max {MAX_HUB_URLS})")
    result: list[str] = []
    for url in parts:
        try:
            parsed = urlsplit(url)
        except ValueError:
            raise ConfigError("HUB_URLS: malformed URL") from None
        if parsed.scheme not in ("http", "https"):
            raise ConfigError("HUB_URLS: only http(s) URLs are supported")
        if not parsed.hostname:
            raise ConfigError("HUB_URLS: URL has no host")
        if parsed.username or parsed.password:
            raise ConfigError("HUB_URLS: credentials in the URL are not allowed")
        if parsed.query or parsed.fragment or parsed.path not in ("", "/"):
            raise ConfigError("HUB_URLS: expected base URLs like https://hub1.example:8443")
        if url not in result:
            result.append(url)
    return tuple(result)


def load_local_config(env: Mapping[str, str] | None = None) -> LocalConfig:
    """Load and validate local parameters from the environment."""

    source = os.environ if env is None else env
    token, token_file = _read_token(source)

    hub_urls = _parse_hub_urls(source.get("HUB_URLS") or "")

    state_dir_raw = (source.get("STATE_DIR") or DEFAULT_STATE_DIR).strip()
    if not state_dir_raw:
        raise ConfigError("STATE_DIR: must not be empty")
    state_dir = Path(state_dir_raw).expanduser()
    if not state_dir.is_absolute():
        raise ConfigError("STATE_DIR: must be an absolute path")

    network_mode = (source.get("NETWORK_MODE") or "host").strip().lower()
    if network_mode not in NETWORK_MODES:
        raise ConfigError(f"NETWORK_MODE: expected one of {', '.join(NETWORK_MODES)}")

    bind_interface = (source.get("BIND_INTERFACE") or "").strip() or None
    if bind_interface is not None and not _IFACE_RE.match(bind_interface):
        raise ConfigError("BIND_INTERFACE: invalid interface name")

    port_raw = (source.get("PORT_RANGE_START") or "").strip()
    if port_raw:
        try:
            port_range_start = int(port_raw, 10)
        except ValueError:
            raise ConfigError("PORT_RANGE_START: expected an integer") from None
    else:
        port_range_start = DEFAULT_PORT_RANGE_START
    if not 1024 <= port_range_start <= 65535 - PORT_RANGE_SIZE:
        raise ConfigError(
            f"PORT_RANGE_START: expected 1024..{65535 - PORT_RANGE_SIZE}"
        )

    agent_version = (source.get("AGENT_VERSION") or __version__).strip()
    if not _VERSION_RE.match(agent_version):
        raise ConfigError("AGENT_VERSION: invalid version string")

    timeout_raw = (source.get("REQUEST_TIMEOUT_S") or "").strip()
    if timeout_raw:
        try:
            request_timeout_s = float(timeout_raw)
        except ValueError:
            raise ConfigError("REQUEST_TIMEOUT_S: expected a number") from None
        if not 1.0 <= request_timeout_s <= 120.0:
            raise ConfigError("REQUEST_TIMEOUT_S: expected 1..120 seconds")
    else:
        request_timeout_s = 20.0

    return LocalConfig(
        sensor_token=token,
        hub_urls=hub_urls,
        state_dir=state_dir,
        network_mode=network_mode,
        bind_interface=bind_interface,
        port_range_start=port_range_start,
        agent_version=agent_version,
        request_timeout_s=request_timeout_s,
        token_file=token_file,
    )


# ---------------------------------------------------------------------------
# remote configuration (GET /v1/config)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Task:
    """One check assigned by the hub."""

    task_id: str
    target_id: str
    target: str
    check: str
    path: str
    profile_id: str | None
    interval_s: int
    timeout_s: int
    control_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class RemoteConfig:
    """A validated, immutable configuration revision."""

    config_rev: str
    expires_at: datetime
    heartbeat_s: int
    traffic_limit_bytes_day: int
    profiles: Mapping[str, Any] = field(repr=False)
    tasks: Mapping[str, Task]

    def is_expired(self, now: datetime | None = None) -> bool:
        moment = now or datetime.now(timezone.utc)
        return moment >= self.expires_at


def _parse_task(
    raw: Any,
    where: str,
    profiles: Mapping[str, Any],
) -> Task:
    item = _as_mapping(raw, where)
    task_id = _as_id(_require(item, "task_id", where), f"{where}.task_id", _ID_RE)
    target_id = _as_id(_require(item, "target_id", where), f"{where}.target_id", _ID_RE)
    target = validate_target_syntax(_require(item, "target", where), f"{where}.target")

    check = _as_str(_require(item, "check", where), f"{where}.check", max_len=32)
    if check not in ALLOWED_CHECKS:
        raise ConfigError(f"{where}.check: unsupported check type")

    path = _as_str(_require(item, "path", where), f"{where}.path", max_len=16)
    if path not in ALLOWED_PATHS:
        raise ConfigError(f"{where}.path: expected one of {', '.join(ALLOWED_PATHS)}")

    profile_id = _require(item, "profile_id", where)
    if profile_id is not None:
        profile_id = _as_id(profile_id, f"{where}.profile_id", _PROFILE_ID_RE)
        if profile_id not in profiles:
            raise ConfigError(f"{where}.profile_id: unknown profile")
    if path == "plain" and profile_id is not None:
        raise ConfigError(f"{where}.profile_id: must be null for the plain path")
    if path != "plain" and profile_id is None:
        raise ConfigError(f"{where}.profile_id: required for non-plain paths")

    interval_s = _as_int(
        _require(item, "interval_s", where),
        f"{where}.interval_s",
        MIN_TASK_INTERVAL_S,
        MAX_TASK_INTERVAL_S,
    )
    timeout_s = _as_int(
        _require(item, "timeout_s", where),
        f"{where}.timeout_s",
        1,
        min(MAX_TASK_TIMEOUT_S, interval_s),
    )

    controls_raw = _require(item, "control_ids", where)
    if not isinstance(controls_raw, list):
        raise ConfigError(f"{where}.control_ids: expected a list")
    control_ids: list[str] = []
    for index, control in enumerate(controls_raw):
        control_id = _as_id(
            control, f"{where}.control_ids[{index}]", _ID_RE
        )
        if control_id == task_id:
            raise ConfigError(f"{where}.control_ids: a task cannot control itself")
        if control_id not in control_ids:
            control_ids.append(control_id)

    return Task(
        task_id=task_id,
        target_id=target_id,
        target=target,
        check=check,
        path=path,
        profile_id=profile_id,
        interval_s=interval_s,
        timeout_s=timeout_s,
        control_ids=tuple(control_ids),
    )


def _parse_profiles(raw: Any) -> dict[str, Any]:
    mapping = _as_mapping(raw, "profiles")
    if len(mapping) > MAX_PROFILES:
        raise ConfigError(f"profiles: too many entries (max {MAX_PROFILES})")
    profiles: dict[str, Any] = {}
    for key, value in mapping.items():
        profile_id = _as_id(key, "profiles key", _PROFILE_ID_RE)
        if isinstance(value, str):
            size = len(value.encode("utf-8"))
        elif isinstance(value, Mapping):
            try:
                size = len(
                    json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode(
                        "utf-8"
                    )
                )
            except (TypeError, ValueError):
                raise ConfigError(
                    f"profiles[{profile_id}]: must be JSON-serializable"
                ) from None
        else:
            raise ConfigError(f"profiles[{profile_id}]: expected a string or an object")
        if size > MAX_PROFILE_BYTES:
            raise ConfigError(f"profiles[{profile_id}]: too large")
        profiles[profile_id] = value
    return profiles


def parse_remote_config(payload: Any, now: datetime | None = None) -> RemoteConfig:
    """Strictly validate a ``GET /v1/config`` body.

    Unknown *optional* fields are ignored as the contract requires, but every
    required field must be present and valid.  ``profiles`` values are never
    echoed in errors.
    """

    if isinstance(payload, (bytes, bytearray)):
        try:
            payload = payload.decode("utf-8")
        except UnicodeDecodeError:
            raise ConfigError("config: response is not UTF-8") from None
    if isinstance(payload, str):
        try:
            payload = json.loads(payload)
        except json.JSONDecodeError:
            raise ConfigError("config: response is not valid JSON") from None

    root = _as_mapping(payload, "config")

    config_rev = _as_id(_require(root, "config_rev", "config"), "config.config_rev", _REV_RE)
    expires_at = parse_rfc3339(
        _require(root, "expires_at", "config"), "config.expires_at"
    )
    heartbeat_s = _as_int(
        _require(root, "heartbeat_s", "config"),
        "config.heartbeat_s",
        MIN_HEARTBEAT_S,
        MAX_HEARTBEAT_S,
    )
    traffic_limit = _as_int(
        _require(root, "traffic_limit_bytes_day", "config"),
        "config.traffic_limit_bytes_day",
        0,
        10**15,
    )

    profiles = _parse_profiles(_require(root, "profiles", "config"))

    tasks_raw = _require(root, "tasks", "config")
    if not isinstance(tasks_raw, list):
        raise ConfigError("config.tasks: expected a list")
    if len(tasks_raw) > MAX_TASKS:
        raise ConfigError(f"config.tasks: too many tasks (max {MAX_TASKS})")

    tasks: dict[str, Task] = {}
    for index, raw_task in enumerate(tasks_raw):
        where = f"config.tasks[{index}]"
        task = _parse_task(raw_task, where, profiles)
        if task.task_id in tasks:
            raise ConfigError(f"{where}.task_id: duplicate task_id")
        tasks[task.task_id] = task

    # Control references must exist and controls must not have controls of
    # Controls must have an empty control_ids list, which also rules out cycles.
    for task in tasks.values():
        for control_id in task.control_ids:
            if control_id not in tasks:
                raise ConfigError(
                    f"config.tasks[{task.task_id}].control_ids: unknown task_id"
                )
            control = tasks[control_id]
            if control.control_ids:
                raise ConfigError(
                    f"config.tasks[{task.task_id}].control_ids: "
                    "a control must not have controls"
                )

    if now is not None and expires_at <= now:
        # A syntactically valid but already expired revision is still valid
        # data; the runner stops tasks until a new revision arrives.  We only
        # keep it so operators can see what hub sent.
        pass

    return RemoteConfig(
        config_rev=config_rev,
        expires_at=expires_at,
        heartbeat_s=heartbeat_s,
        traffic_limit_bytes_day=traffic_limit,
        profiles=profiles,
        tasks=tasks,
    )
