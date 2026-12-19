"""Network checks for the sensor agent.

Everything here uses the standard library only.  The module owns:

* the strict result format (``outcome`` / ``reason`` / finite ``metrics``);
* SSRF protection - task targets must resolve to public addresses, redirects
  are never followed, and the connection is made to the verified address;
* a daily traffic budget shared by all checks;
* plain-path controls (DNS UDP/TCP, HTTPS, UDP, plain egress confirmation);
* VPN-path checks: an isolated Xray/Hysteria process is started on a free
  loopback port from ``PORT_RANGE_START..+100`` and probes run through its
  SOCKS5 (and UDP ASSOCIATE) interface;
* MTU and throughput measurement within the traffic budget.

Synthetic UDP uses DNS (port 53) or STUN binding requests as the responder, so
``loss_pct``/``jitter_ms`` describe real round trips instead of guessing.
MTU through a SOCKS proxy is reported as ``skipped``/``unsupported``: the
loopback socket to the proxy does not expose the tunnel's path MTU, and a
number invented from loopback would be worse than no number at all.
"""

from __future__ import annotations

import contextlib
import fcntl
import ipaddress
import json
import logging
import math
import os
import random
import re
import shutil
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping
from urllib.parse import urlsplit

from . import __version__
from .config import PORT_RANGE_SIZE, Task

LOG = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# constants
# ---------------------------------------------------------------------------

PUBLIC_DNS_RESOLVERS = ("1.1.1.1", "8.8.8.8", "9.9.9.9")
DEFAULT_HTTPS_TARGET = "https://www.cloudflare.com/cdn-cgi/trace"
DEFAULT_PLAIN_TCP_TARGET = ("1.1.1.1", 443)
MAX_HTTP_BODY = 256 * 1024
MAX_SUBSCRIPTION_BODY = 1024 * 1024
SUBSCRIPTION_HWID = "edge-sensor-diag"
SUBSCRIPTION_USER_AGENT = "EdgeSensor/1.0 (Linux)"
SUBSCRIPTION_CONTROL_TARGET = "https://www.google.com/generate_204"
MIN_CONTROL_BUDGET_S = 1.0
MIN_SPEED_BYTES = 200 * 1024
MAX_SPEED_BYTES = 5 * 1024 * 1024
MAX_SPEED_SECONDS = 10.0
PROCESS_START_TIMEOUT = 15.0
UDP_PROBE_COUNT = 6
UDP_PROBE_TIMEOUT = 1.5
BUDGET_FILE_NAME = "traffic-budget.json"

OUTCOMES = frozenset({"ok", "fail", "error", "skipped"})
METRIC_KEYS = frozenset(
    {"duration_ms", "jitter_ms", "loss_pct", "mtu_bytes", "throughput_bps"}
)

REASON_CODES = frozenset(
    {
        "timeout",
        "connect_failed",
        "tls_failed",
        "dns_failed",
        "udp_failed",
        "http_status",
        "invalid_subscription",
        "process_failed",
        "proxy_failed",
        "budget_exceeded",
        "missing_control",
        "control_failed",
        "not_confirmed",
        "unsupported",
        "unsupported_profile",
        "target_rejected",
        "internal_error",
        "binary_missing",
    }
)

_REASON_OUTCOME = {
    "timeout": "fail",
    "connect_failed": "fail",
    "tls_failed": "fail",
    "dns_failed": "fail",
    "udp_failed": "fail",
    "http_status": "fail",
    "invalid_subscription": "fail",
    "process_failed": "error",
    "proxy_failed": "error",
    "binary_missing": "error",
    "unsupported_profile": "error",
    "target_rejected": "error",
    "internal_error": "error",
    "budget_exceeded": "skipped",
    "missing_control": "skipped",
    "control_failed": "skipped",
    "not_confirmed": "skipped",
    "unsupported": "skipped",
}

_VPN_IFACE_PREFIXES = (
    "tun",
    "tap",
    "wg",
    "ppp",
    "utun",
    "ipsec",
    "vpn",
    "tailscale",
    "zt",
    "nordlynx",
    "mullvad",
    "proton",
    "wireguard",
)

_SIOCGIFADDR = 0x8915
_IP_MTU = 14
_IPV6_MTU = 24
_IP_MTU_DISCOVER = 10
_IP_PMTUDISC_DO = 2


# ---------------------------------------------------------------------------
# result model
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CheckResult:
    outcome: str
    reason: str | None = None
    metrics: Mapping[str, float] = field(default_factory=dict)

    def validate(self) -> None:
        if self.outcome not in OUTCOMES:
            raise ValueError(f"invalid outcome {self.outcome!r}")
        if self.outcome == "ok":
            if self.reason is not None:
                raise ValueError("reason must be null when outcome is ok")
        elif self.reason not in REASON_CODES:
            raise ValueError(f"invalid reason {self.reason!r}")
        for key, value in self.metrics.items():
            if key not in METRIC_KEYS:
                raise ValueError(f"invalid metric key {key!r}")
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise ValueError(f"metric {key!r} must be a finite number")
            if not math.isfinite(float(value)):
                raise ValueError(f"metric {key!r} must be finite")
            if value < 0:
                raise ValueError(f"metric {key!r} must be non-negative")
        if "loss_pct" in self.metrics and self.metrics["loss_pct"] > 100:
            raise ValueError("loss_pct must be <= 100")


class CheckFailure(Exception):
    """A check could not be completed; carries a contract reason code."""

    def __init__(self, reason: str) -> None:
        if reason not in REASON_CODES:
            reason = "internal_error"
        super().__init__(reason)
        self.reason = reason

    @property
    def outcome(self) -> str:
        return _REASON_OUTCOME.get(self.reason, "error")


def _result(
    outcome: str,
    reason: str | None,
    started: float,
    **metrics: float,
) -> CheckResult:
    duration = round((time.monotonic() - started) * 1000.0, 3)
    values: dict[str, float] = {"duration_ms": duration}
    values.update(metrics)
    result = CheckResult(outcome=outcome, reason=reason, metrics=values)
    try:
        result.validate()
    except ValueError:
        LOG.error("internal: produced an invalid result, reporting internal_error")
        result = CheckResult(
            outcome="error", reason="internal_error", metrics={"duration_ms": duration}
        )
    return result


# ---------------------------------------------------------------------------
# daily traffic budget
# ---------------------------------------------------------------------------


class BudgetExceeded(Exception):
    """The daily traffic budget would be exceeded."""


class TrafficBudget:
    """Thread/process-safe daily byte budget persisted next to the queue.

    ``limit_bytes == 0`` means "no traffic at all": every traffic-spending
    check is skipped until hub raises the limit.  The file is rewritten
    atomically and guarded by ``flock`` so a restart keeps the day's usage.
    """

    def __init__(
        self,
        limit_bytes: int,
        state_path: str | Path | None = None,
    ) -> None:
        self._mutex = threading.Lock()
        self._limit = max(0, int(limit_bytes))
        self._path = Path(state_path) if state_path is not None else None
        self._day = self._today()
        self._used = 0
        self._read_state()

    @staticmethod
    def _today() -> str:
        return datetime.now(timezone.utc).strftime("%Y-%m-%d")

    def _read_state(self) -> None:
        if self._path is None:
            return
        try:
            data = json.loads(self._path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            self._used = 0
            return
        if isinstance(data, dict) and data.get("day") == self._day:
            try:
                self._used = max(0, int(data.get("used", 0)))
            except (TypeError, ValueError):
                self._used = 0
        else:
            self._used = 0

    def _write_state(self) -> None:
        if self._path is None:
            return
        self._path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self._path.with_name(f".{self._path.name}.{os.getpid()}.tmp")
        payload = json.dumps({"day": self._day, "used": self._used})
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, payload.encode("utf-8"))
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp_path, self._path)

    @contextlib.contextmanager
    def _locked(self) -> Iterator[None]:
        if self._path is None:
            yield
            return
        lock_path = self._path.with_name(self._path.name + ".lock")
        self._path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            today = self._today()
            if today != self._day:
                self._day = today
                self._used = 0
            self._read_state()
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    def update_limit(self, limit_bytes: int) -> None:
        with self._mutex, self._locked():
            self._limit = max(0, int(limit_bytes))

    @property
    def limit(self) -> int:
        return self._limit

    def remaining(self) -> int:
        with self._mutex, self._locked():
            return max(0, self._limit - self._used)

    def spend(self, amount: int) -> None:
        count = int(amount)
        if count <= 0:
            return
        with self._mutex, self._locked():
            if self._used + count > self._limit:
                raise BudgetExceeded(
                    f"daily traffic budget exceeded ({self._used}+{count}>{self._limit})"
                )
            self._used += count
            self._write_state()


def _spend(ctx: "CheckContext", amount: int) -> None:
    if ctx.budget is not None:
        ctx.budget.spend(amount)


# ---------------------------------------------------------------------------
# targets and SSRF protection
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ParsedTarget:
    scheme: str
    host: str
    port: int
    path: str


def is_public_address(address: str) -> bool:
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return False
    return bool(parsed.is_global) and not parsed.is_multicast


def resolve_public(host: str) -> list[str]:
    """Resolve a host and reject it if any address is private/local.

    Every resolved address must be public: a name that maps to both a public
    and a private address is refused entirely.
    """

    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise CheckFailure("dns_failed") from None
    addresses: list[str] = []
    for info in infos:
        address = str(info[4][0]).split("%", 1)[0]
        if not is_public_address(address):
            raise CheckFailure("target_rejected")
        if address not in addresses:
            addresses.append(address)
    if not addresses:
        raise CheckFailure("dns_failed")
    return addresses


_LOCAL_SUFFIXES = (".local", ".internal", ".localhost", ".home.arpa")


def _reject_local_name(host: str) -> None:
    lowered = host.lower().rstrip(".")
    if lowered == "localhost" or lowered.endswith(_LOCAL_SUFFIXES):
        raise CheckFailure("target_rejected")


def parse_url_target(target: str) -> ParsedTarget:
    if any(ch.isspace() for ch in target):
        raise CheckFailure("target_rejected")
    parsed = urlsplit(target)
    if parsed.scheme not in ("http", "https"):
        raise CheckFailure("target_rejected")
    if not parsed.hostname or parsed.username or parsed.password:
        raise CheckFailure("target_rejected")
    try:
        port = parsed.port
    except ValueError:
        raise CheckFailure("target_rejected") from None
    port = port or (443 if parsed.scheme == "https" else 80)
    if not 1 <= port <= 65535:
        raise CheckFailure("target_rejected")
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    if any(ch.isspace() for ch in path):
        raise CheckFailure("target_rejected")
    _reject_local_name(parsed.hostname)
    return ParsedTarget(
        scheme=parsed.scheme, host=parsed.hostname, port=port, path=path
    )


def parse_host_port(target: str, default_port: int) -> tuple[str, int]:
    text = target.strip()
    if not text or any(ch.isspace() for ch in text) or "://" in text:
        raise CheckFailure("target_rejected")
    host: str
    port = default_port
    if text.startswith("["):  # [IPv6] or [IPv6]:port
        end = text.find("]")
        if end < 0:
            raise CheckFailure("target_rejected")
        host = text[1:end]
        rest = text[end + 1 :]
        if rest.startswith(":"):
            port_text = rest[1:]
        elif rest:
            raise CheckFailure("target_rejected")
        else:
            port_text = ""
    elif text.count(":") == 1:
        host, port_text = text.rsplit(":", 1)
    else:
        host, port_text = text, ""
    if port_text:
        try:
            port = int(port_text, 10)
        except ValueError:
            raise CheckFailure("target_rejected") from None
    if not host or not 1 <= port <= 65535:
        raise CheckFailure("target_rejected")
    _reject_local_name(host)
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        if not is_public_address(str(literal)):
            raise CheckFailure("target_rejected")
    return host, port


_DOMAIN_LABEL_RE = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)$")


def parse_domain_target(target: str) -> str:
    text = target.strip().rstrip(".")
    if not 1 <= len(text) <= 253 or any(ch.isspace() for ch in text):
        raise CheckFailure("target_rejected")
    labels = text.split(".")
    if len(labels) < 2 or any(not _DOMAIN_LABEL_RE.match(label) for label in labels):
        raise CheckFailure("target_rejected")
    _reject_local_name(text)
    return text


# ---------------------------------------------------------------------------
# sockets, HTTP and DNS
# ---------------------------------------------------------------------------


def _connect_ip(
    address: str,
    port: int,
    timeout: float,
    bind_ip: str | None = None,
) -> socket.socket:
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        if bind_ip and family == socket.AF_INET:
            sock.bind((bind_ip, 0))
        sock.connect((address, port))
    except socket.timeout:
        sock.close()
        raise CheckFailure("timeout") from None
    except OSError:
        sock.close()
        raise CheckFailure("connect_failed") from None
    return sock


def _open_tcp(
    host: str,
    port: int,
    timeout: float,
    ctx: "CheckContext",
    proxy: "ProxyHandle | None",
) -> socket.socket:
    addresses = resolve_public(host)
    if proxy is not None:
        return socks5_open(proxy.host, proxy.port, addresses[0], port, timeout)
    return _connect_ip(addresses[0], port, timeout, ctx.bind_ip)


def _remaining_timeout(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise CheckFailure("timeout")
    return remaining


def _read_http_response(
    sock: socket.socket,
    limit: int,
    deadline: float,
    on_bytes: Callable[[int], None] | None = None,
) -> tuple[int, int]:
    """Read status line + up to ``limit`` body bytes. Returns (status, bytes)."""

    buffer = b""
    while b"\r\n" not in buffer:
        sock.settimeout(min(5.0, _remaining_timeout(deadline)))
        try:
            chunk = sock.recv(4096)
        except socket.timeout:
            raise CheckFailure("timeout") from None
        except OSError:
            raise CheckFailure("connect_failed") from None
        if not chunk:
            raise CheckFailure("http_status")
        buffer += chunk
        if len(buffer) > 65536:
            raise CheckFailure("http_status")
    status_line, _, rest = buffer.partition(b"\r\n")
    parts = status_line.split()
    if len(parts) < 2 or not parts[0].startswith(b"HTTP/"):
        raise CheckFailure("http_status")
    try:
        status = int(parts[1])
    except ValueError:
        raise CheckFailure("http_status") from None
    received = len(rest)
    if on_bytes and rest:
        on_bytes(len(rest))
    while received < limit:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        sock.settimeout(min(5.0, remaining))
        try:
            chunk = sock.recv(min(65536, limit - received))
        except socket.timeout:
            break
        except OSError:
            break
        if not chunk:
            break
        received += len(chunk)
        if on_bytes:
            on_bytes(len(chunk))
    return status, received


def _http_probe(
    ctx: "CheckContext",
    proxy: "ProxyHandle | None",
    target: ParsedTarget,
    timeout: float,
    read_limit: int,
    max_seconds: float | None = None,
) -> tuple[int, int, float]:
    started = time.monotonic()
    sock = _open_tcp(target.host, target.port, timeout, ctx, proxy)
    try:
        if target.scheme == "https":
            context = ssl.create_default_context()
            try:
                sock = context.wrap_socket(sock, server_hostname=target.host)
            except ssl.SSLError:
                raise CheckFailure("tls_failed") from None
            except OSError:
                raise CheckFailure("tls_failed") from None
        host_header = target.host
        if (target.scheme == "https" and target.port != 443) or (
            target.scheme == "http" and target.port != 80
        ):
            host_header = f"{target.host}:{target.port}"
        request = (
            f"GET {target.path} HTTP/1.1\r\n"
            f"Host: {host_header}\r\n"
            f"User-Agent: edge-sensor/{ctx.agent_version}\r\n"
            "Accept: */*\r\n"
            "Connection: close\r\n\r\n"
        ).encode("latin-1", "replace")
        try:
            sock.sendall(request)
        except socket.timeout:
            raise CheckFailure("timeout") from None
        except OSError:
            raise CheckFailure("connect_failed") from None
        _spend(ctx, len(request))
        deadline = started + min(timeout, max_seconds or timeout)
        status, received = _read_http_response(
            sock, read_limit, deadline, on_bytes=lambda n: _spend(ctx, n)
        )
        return status, received, time.monotonic() - started
    finally:
        sock.close()


def _read_http_body(
    sock: socket.socket,
    limit: int,
    deadline: float,
    on_bytes: Callable[[int], None] | None = None,
) -> tuple[int, bytes]:
    """Read the status line, headers and a bounded, de-chunked body.

    Only the body of an HTTP 200 is downloaded: error pages are never needed
    and would spend the traffic budget for nothing.  Header values are parsed
    for framing but are never returned or logged.
    """

    buffer = b""
    while b"\r\n\r\n" not in buffer:
        sock.settimeout(min(5.0, _remaining_timeout(deadline)))
        try:
            chunk = sock.recv(4096)
        except socket.timeout:
            raise CheckFailure("timeout") from None
        except OSError:
            raise CheckFailure("connect_failed") from None
        if not chunk:
            raise CheckFailure("http_status")
        buffer += chunk
        if len(buffer) > 65536:
            raise CheckFailure("http_status")
    head, _, rest = buffer.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    parts = lines[0].split()
    if len(parts) < 2 or not parts[0].startswith(b"HTTP/"):
        raise CheckFailure("http_status")
    try:
        status = int(parts[1])
    except ValueError:
        raise CheckFailure("http_status") from None

    headers: dict[str, str] = {}
    for line in lines[1:]:
        name, sep, value = line.partition(b":")
        if sep:
            headers[name.strip().lower().decode("latin-1", "replace")] = (
                value.strip().decode("latin-1", "replace")
            )

    if status != 200:
        return status, b""

    def take(count: int) -> bytes:
        nonlocal rest
        while len(rest) < count:
            sock.settimeout(min(5.0, _remaining_timeout(deadline)))
            try:
                chunk = sock.recv(min(65536, count - len(rest)))
            except socket.timeout:
                raise CheckFailure("timeout") from None
            except OSError:
                raise CheckFailure("connect_failed") from None
            if not chunk:
                raise CheckFailure("http_status")
            rest += chunk
        data, rest = rest[:count], rest[count:]
        return data

    body = bytearray()
    chunked = "chunked" in headers.get("transfer-encoding", "").lower()
    if chunked:
        while len(body) < limit:
            size_line = b""
            while b"\r\n" not in size_line:
                size_line += take(1)
                if len(size_line) > 32:
                    raise CheckFailure("http_status")
            try:
                size = int(size_line.split(b";", 1)[0].strip(), 16)
            except ValueError:
                raise CheckFailure("http_status") from None
            if size <= 0:
                break
            remaining = max(0, limit - len(body))
            if size > remaining:
                body += take(remaining)
                break
            body += take(size)
            take(2)  # CRLF after the chunk payload
    elif "content-length" in headers:
        try:
            declared = int(headers["content-length"])
        except ValueError:
            raise CheckFailure("http_status") from None
        if declared < 0:
            raise CheckFailure("http_status")
        wanted = min(declared, limit)
        if wanted:
            body += take(wanted)
    else:
        while len(body) < limit:
            if rest:
                data = rest[: limit - len(body)]
                rest = rest[len(data) :]
            else:
                sock.settimeout(min(5.0, _remaining_timeout(deadline)))
                try:
                    data = sock.recv(min(65536, limit - len(body)))
                except socket.timeout:
                    break
                except OSError:
                    break
                if not data:
                    break
            body += data
    if on_bytes and body:
        on_bytes(len(body))
    return status, bytes(body)


def _https_get(
    ctx: "CheckContext",
    target: ParsedTarget,
    timeout: float,
    limit: int,
    headers: Mapping[str, str] | None = None,
) -> tuple[int, bytes]:
    """Direct GET with explicit headers; returns ``(status, bounded body)``.

    The connection is made to the SSRF-verified address (no proxy, no
    redirects).  Target, headers and body are never logged: a subscription URL
    carries a secret ``sub_id`` and its body carries uuids.
    """

    started = time.monotonic()
    sock = _open_tcp(target.host, target.port, timeout, ctx, None)
    try:
        if target.scheme == "https":
            context = ssl.create_default_context()
            try:
                sock = context.wrap_socket(sock, server_hostname=target.host)
            except ssl.SSLError:
                raise CheckFailure("tls_failed") from None
            except OSError:
                raise CheckFailure("tls_failed") from None
        host_header = target.host
        if (target.scheme == "https" and target.port != 443) or (
            target.scheme == "http" and target.port != 80
        ):
            host_header = f"{target.host}:{target.port}"
        lines = [
            f"GET {target.path} HTTP/1.1",
            f"Host: {host_header}",
            "Accept: application/json, */*",
            "Connection: close",
        ]
        for name, value in (headers or {}).items():
            lines.append(f"{name}: {value}")
        request = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1", "replace")
        try:
            sock.sendall(request)
        except socket.timeout:
            raise CheckFailure("timeout") from None
        except OSError:
            raise CheckFailure("connect_failed") from None
        _spend(ctx, len(request))
        deadline = started + timeout
        return _read_http_body(
            sock, limit, deadline, on_bytes=lambda count: _spend(ctx, count)
        )
    finally:
        sock.close()


def _dns_query(name: str, qtype: int = 1) -> tuple[int, bytes]:
    txid = random.randrange(0, 65536)
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    qname = (
        b"".join(
            bytes([len(label)]) + label.encode("idna")
            for label in name.rstrip(".").split(".")
        )
        + b"\x00"
    )
    return txid, header + qname + struct.pack("!HH", qtype, 1)


def _dns_response_ok(data: bytes, txid: int) -> bool:
    if len(data) < 12:
        return False
    got_txid, flags, _qd, answers, _ns, _ar = struct.unpack("!HHHHHH", data[:12])
    return got_txid == txid and (flags & 0x000F) == 0 and answers >= 1


def _dns_udp_direct(
    server: str, name: str, timeout: float, bind_ip: str | None = None
) -> float:
    txid, query = _dns_query(name)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        if bind_ip:
            sock.bind((bind_ip, 0))
        sock.settimeout(timeout)
        started = time.monotonic()
        sock.sendto(query, (server, 53))
        data, _ = sock.recvfrom(4096)
        elapsed = (time.monotonic() - started) * 1000.0
    except socket.timeout:
        raise CheckFailure("timeout") from None
    except OSError:
        raise CheckFailure("dns_failed") from None
    finally:
        sock.close()
    if not _dns_response_ok(data, txid):
        raise CheckFailure("dns_failed")
    return elapsed


def _dns_tcp_socket(sock: socket.socket, name: str, timeout: float) -> float:
    txid, query = _dns_query(name)
    sock.settimeout(timeout)
    started = time.monotonic()
    try:
        sock.sendall(struct.pack("!H", len(query)) + query)
        length_raw = _recv_exact(sock, 2)
        length = struct.unpack("!H", length_raw)[0]
        if not 12 <= length <= 4096:
            raise CheckFailure("dns_failed")
        data = _recv_exact(sock, length)
    except socket.timeout:
        raise CheckFailure("timeout") from None
    except OSError:
        raise CheckFailure("dns_failed") from None
    elapsed = (time.monotonic() - started) * 1000.0
    if not _dns_response_ok(data, txid):
        raise CheckFailure("dns_failed")
    return elapsed


def _dns_tcp_direct(
    server: str, name: str, timeout: float, bind_ip: str | None = None
) -> float:
    sock = _connect_ip(server, 53, timeout, bind_ip)
    try:
        return _dns_tcp_socket(sock, name, timeout)
    finally:
        sock.close()


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise CheckFailure("connect_failed")
        data += chunk
    return data


# ---------------------------------------------------------------------------
# SOCKS5 (Xray/Hysteria local proxy)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ProxyHandle:
    host: str
    port: int
    kind: str


def _address_payload(host: str, port: int) -> bytes:
    try:
        parsed = ipaddress.ip_address(host)
    except ValueError:
        encoded = host.encode("idna")
        if len(encoded) > 255:
            raise CheckFailure("target_rejected") from None
        return b"\x03" + bytes([len(encoded)]) + encoded + struct.pack("!H", port)
    if parsed.version == 4:
        return b"\x01" + parsed.packed + struct.pack("!H", port)
    return b"\x04" + parsed.packed + struct.pack("!H", port)


def _read_address(sock: socket.socket, atyp: int) -> tuple[str, int]:
    if atyp == 1:
        host = socket.inet_ntoa(_recv_exact(sock, 4))
    elif atyp == 3:
        length = _recv_exact(sock, 1)[0]
        host = _recv_exact(sock, length).decode("idna")
    elif atyp == 4:
        host = socket.inet_ntop(socket.AF_INET6, _recv_exact(sock, 16))
    else:
        raise CheckFailure("proxy_failed")
    port = struct.unpack("!H", _recv_exact(sock, 2))[0]
    return host, port


def _socks_greeting(sock: socket.socket) -> None:
    sock.sendall(b"\x05\x01\x00")
    reply = _recv_exact(sock, 2)
    if reply != b"\x05\x00":
        raise CheckFailure("proxy_failed")


def socks5_open(
    proxy_host: str,
    proxy_port: int,
    dest_host: str,
    dest_port: int,
    timeout: float,
) -> socket.socket:
    try:
        sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    except OSError:
        raise CheckFailure("proxy_failed") from None
    sock.settimeout(timeout)
    try:
        _socks_greeting(sock)
        sock.sendall(b"\x05\x01\x00" + _address_payload(dest_host, dest_port))
        head = _recv_exact(sock, 4)
        if head[0] != 5 or head[1] != 0:
            raise CheckFailure("proxy_failed")
        _read_address(sock, head[3])
    except (OSError, socket.timeout):
        sock.close()
        raise CheckFailure("proxy_failed") from None
    except CheckFailure:
        sock.close()
        raise
    return sock


class _SocksUdpSocket:
    """Holds SOCKS5 TCP control channel open while sending/receiving on a real UDP socket."""

    def __init__(self, ctrl_sock: socket.socket, udp_sock: socket.socket) -> None:
        self._ctrl = ctrl_sock
        self._udp = udp_sock

    def settimeout(self, timeout: float) -> None:
        self._udp.settimeout(timeout)

    def sendto(self, data: bytes, addr: tuple[str, int]) -> int:
        return self._udp.sendto(data, addr)

    def recvfrom(self, bufsize: int) -> tuple[bytes, Any]:
        return self._udp.recvfrom(bufsize)

    def close(self) -> None:
        try:
            self._udp.close()
        finally:
            self._ctrl.close()


def socks5_udp_associate(
    proxy_host: str, proxy_port: int, timeout: float
) -> tuple[_SocksUdpSocket, tuple[str, int]]:
    try:
        sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    except OSError:
        raise CheckFailure("proxy_failed") from None
    sock.settimeout(timeout)
    try:
        _socks_greeting(sock)
        sock.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        head = _recv_exact(sock, 4)
        if head[0] != 5 or head[1] != 0:
            raise CheckFailure("proxy_failed")
        relay_host, relay_port = _read_address(sock, head[3])
        if relay_host in ("0.0.0.0", "::"):
            relay_host = proxy_host
        family = socket.AF_INET6 if ":" in relay_host else socket.AF_INET
        udp_sock = socket.socket(family, socket.SOCK_DGRAM)
        udp_sock.settimeout(timeout)
        return _SocksUdpSocket(sock, udp_sock), (relay_host, relay_port)
    except (OSError, socket.timeout):
        sock.close()
        raise CheckFailure("proxy_failed") from None
    except CheckFailure:
        sock.close()
        raise


def _socks_udp_send(
    sock: socket.socket,
    relay: tuple[str, int],
    dest_host: str,
    dest_port: int,
    payload: bytes,
) -> None:
    sock.sendto(b"\x00\x00\x00" + _address_payload(dest_host, dest_port) + payload, relay)


def _socks_udp_recv(sock: socket.socket, timeout: float) -> tuple[str, int, bytes]:
    sock.settimeout(timeout)
    try:
        data, _ = sock.recvfrom(65535)
    except socket.timeout:
        raise CheckFailure("timeout") from None
    except OSError:
        raise CheckFailure("proxy_failed") from None
    if len(data) < 4 or data[:3] != b"\x00\x00\x00":
        raise CheckFailure("proxy_failed")
    atyp = data[3]
    offset = 4
    try:
        if atyp == 1:
            host = socket.inet_ntoa(data[offset : offset + 4])
            offset += 4
        elif atyp == 3:
            length = data[offset]
            offset += 1
            host = data[offset : offset + length].decode("idna", "replace")
            offset += length
        elif atyp == 4:
            host = socket.inet_ntop(socket.AF_INET6, data[offset : offset + 16])
            offset += 16
        else:
            raise CheckFailure("proxy_failed")
        port = struct.unpack("!H", data[offset : offset + 2])[0]
    except (IndexError, struct.error, UnicodeDecodeError):
        raise CheckFailure("proxy_failed") from None
    offset += 2
    return host, port, data[offset:]


# ---------------------------------------------------------------------------
# process isolation for VPN-path checks
# ---------------------------------------------------------------------------


@dataclass
class CheckContext:
    network_mode: str = "host"
    bind_interface: str | None = None
    bind_ip: str | None = None
    port_range_start: int = 28900
    budget: TrafficBudget | None = None
    profiles: Mapping[str, Any] = field(default_factory=dict)
    tmp_dir: Path = Path("/tmp")
    xray_bin: str | None = None
    hysteria_bin: str | None = None
    agent_version: str = __version__


def _resolve_binary(name: str, ctx: CheckContext) -> str:
    configured = ctx.xray_bin if name == "xray" else ctx.hysteria_bin
    if configured:
        return configured
    found = shutil.which(name)
    if found:
        return found
    for candidate in (f"/usr/local/bin/{name}", f"/usr/bin/{name}"):
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    raise CheckFailure("binary_missing")


def _pick_free_port(start: int) -> int:
    for port in range(start, start + PORT_RANGE_SIZE):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.bind(("127.0.0.1", port))
        except OSError:
            continue
        finally:
            sock.close()
        return port
    raise CheckFailure("process_failed")


def _write_private(path: Path, content: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, content.encode("utf-8"))
    finally:
        os.close(fd)


def _materialize_profile(
    profile: Any, port: int, directory: Path
) -> tuple[str, Path]:
    """Write a client config for Xray or Hysteria. Never logs its content."""

    if isinstance(profile, str):
        try:
            profile = json.loads(profile)
        except json.JSONDecodeError:
            raise CheckFailure("unsupported_profile") from None
    if not isinstance(profile, Mapping):
        raise CheckFailure("unsupported_profile")

    kind = profile.get("type")
    raw_config = profile.get("config", profile)
    if not isinstance(raw_config, Mapping):
        raise CheckFailure("unsupported_profile")
    config = dict(raw_config)
    # ``fallback`` is a sensor-side hint for the effective path, not an
    # Xray/Hysteria option; a strict parser must not see it.
    config.pop("fallback", None)

    is_hysteria = kind == "hysteria2" or (
        kind is None
        and "server" in config
        and "outbounds" not in config
        and ("auth" in config or "tls" in config)
    )
    if kind not in (None, "xray", "hysteria2"):
        raise CheckFailure("unsupported_profile")

    if is_hysteria:
        # Only the loopback SOCKS5 listener is allowed; drop any other
        # listener the profile might carry.
        for key in ("http", "tcpForwarding", "udpForwarding", "tun"):
            config.pop(key, None)
        config["socks5"] = {"listen": f"127.0.0.1:{port}"}
        path = directory / "hysteria.json"
        # YAML is a superset of JSON, so Hysteria's YAML parser accepts it.
        _write_private(path, json.dumps(config, ensure_ascii=False))
        return "hysteria", path

    if "outbounds" not in config:
        raise CheckFailure("unsupported_profile")
    config["inbounds"] = [
        {
            "tag": "sensor-socks",
            "listen": "127.0.0.1",
            "port": port,
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": True},
            "sniffing": {"enabled": False},
        }
    ]
    config["log"] = {"loglevel": "warning"}
    path = directory / "xray.json"
    _write_private(path, json.dumps(config, ensure_ascii=False))
    return "xray", path


def _child_env(home: Path) -> dict[str, str]:
    """Minimal environment: the sensor token is not passed to children."""

    return {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": str(home),
        "TMPDIR": "/tmp",
        "LANG": "C.UTF-8",
    }


def _wait_port(proc: subprocess.Popen[bytes], port: int, timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            return False
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return True
        except OSError:
            time.sleep(0.1)
    return False


def _stop_process(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass


@contextlib.contextmanager
def _profile_process(
    profile: Any, ctx: CheckContext, start_timeout: float = PROCESS_START_TIMEOUT
) -> Iterator[ProxyHandle]:
    """Start an isolated Xray/Hysteria client for one profile object."""

    port = _pick_free_port(ctx.port_range_start)
    directory = Path(
        tempfile.mkdtemp(prefix="sensor-profile-", dir=str(ctx.tmp_dir))
    )
    os.chmod(directory, 0o700)
    proc: subprocess.Popen[bytes] | None = None
    try:
        kind, config_path = _materialize_profile(profile, port, directory)
        binary = _resolve_binary("xray" if kind == "xray" else "hysteria", ctx)
        command = (
            [binary, "run", "-c", str(config_path)]
            if kind == "xray"
            else [binary, "client", "-c", str(config_path)]
        )
        with open(directory / "client.log", "wb") as log_file:
            proc = subprocess.Popen(
                command,
                stdout=log_file,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                cwd=str(directory),
                env=_child_env(directory),
            )
        if not _wait_port(proc, port, max(0.5, start_timeout)):
            raise CheckFailure("process_failed")
        yield ProxyHandle(host="127.0.0.1", port=port, kind=kind)
    finally:
        if proc is not None:
            _stop_process(proc)
        shutil.rmtree(directory, ignore_errors=True)


@contextlib.contextmanager
def profile_proxy(profile_id: str, ctx: CheckContext) -> Iterator[ProxyHandle]:
    """Start an isolated Xray/Hysteria client for ``ctx.profiles[profile_id]``."""

    profile = ctx.profiles.get(profile_id)
    if profile is None:
        raise CheckFailure("unsupported_profile")
    with _profile_process(profile, ctx) as handle:
        yield handle


# ---------------------------------------------------------------------------
# plain-path controls
# ---------------------------------------------------------------------------


def _default_route_interface() -> str | None:
    try:
        lines = Path("/proc/net/route").read_text(encoding="ascii").splitlines()[1:]
    except OSError:
        return None
    for line in lines:
        fields = line.split()
        if len(fields) >= 2 and fields[1] == "00000000":
            return fields[0]
    return None


def interface_ipv4(name: str) -> str | None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        packed = struct.pack("256s", name.encode("ascii", "replace")[:15])
        info = fcntl.ioctl(sock.fileno(), _SIOCGIFADDR, packed)
        return socket.inet_ntoa(info[20:24])
    except OSError:
        return None
    finally:
        sock.close()


def _looks_like_vpn(name: str) -> bool:
    lowered = name.lower()
    return any(lowered.startswith(prefix) for prefix in _VPN_IFACE_PREFIXES)


def check_plain_egress(timeout: float, ctx: CheckContext) -> CheckResult:
    started = time.monotonic()
    interface = ctx.bind_interface or _default_route_interface()
    if interface is None:
        return _result("fail", "connect_failed", started)
    if _looks_like_vpn(interface):
        return _result("skipped", "not_confirmed", started)
    address = interface_ipv4(interface)
    if address is None:
        return _result("skipped", "not_confirmed", started)
    host, port = DEFAULT_PLAIN_TCP_TARGET
    try:
        sock = _connect_ip(host, port, timeout, bind_ip=address)
    except CheckFailure:
        if interface == _default_route_interface():
            return _result("fail", "connect_failed", started)
        return _result("skipped", "not_confirmed", started)
    sock.close()
    return _result("ok", None, started)


# ---------------------------------------------------------------------------
# individual checks
# ---------------------------------------------------------------------------


def _udp_exchange(
    send: Callable[[bytes], None],
    recv: Callable[[float], bytes | None],
    match: Callable[[bytes, bytes], bool],
    make_payload: Callable[[int], tuple[bytes, bytes]],
    *,
    count: int = UDP_PROBE_COUNT,
    timeout: float = UDP_PROBE_TIMEOUT,
) -> dict[str, float]:
    rtts: list[float] = []
    sent = 0
    for index in range(count):
        payload, marker = make_payload(index)
        sent += 1
        started = time.monotonic()
        try:
            send(payload)
        except OSError:
            raise CheckFailure("udp_failed") from None
        deadline = started + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            try:
                answer = recv(remaining)
            except CheckFailure:
                break
            if answer is not None and match(answer, marker):
                rtts.append((time.monotonic() - started) * 1000.0)
                break
        time.sleep(0.05)
    loss = 100.0 * (sent - len(rtts)) / sent if sent else 100.0
    if len(rtts) >= 2:
        jitter = sum(abs(a - b) for a, b in zip(rtts, rtts[1:])) / (len(rtts) - 1)
    else:
        jitter = 0.0
    return {"loss_pct": round(loss, 3), "jitter_ms": round(jitter, 3)}


def _dns_marker_match(answer: bytes, marker: bytes) -> bool:
    return _dns_response_ok(answer, struct.unpack("!H", marker)[0])


def _dns_probe(name: str) -> tuple[bytes, bytes]:
    txid, query = _dns_query(name)
    return query, struct.pack("!H", txid)


def _udp_exchange_any(
    ctx: CheckContext,
    proxy: ProxyHandle | None,
    address: str,
    port: int,
    make_payload: Callable[[int], tuple[bytes, bytes]],
    match: Callable[[bytes, bytes], bool],
    *,
    timeout: float,
    per_probe: float,
    count: int,
) -> dict[str, float]:
    """Run UDP probes directly or through the proxy's UDP ASSOCIATE."""

    if proxy is not None:
        udp_sock, relay = socks5_udp_associate(proxy.host, proxy.port, timeout)
        try:
            send = lambda payload: _socks_udp_send(  # noqa: E731
                udp_sock, relay, address, port, payload
            )

            def recv(wait: float) -> bytes | None:
                try:
                    return _socks_udp_recv(udp_sock, wait)[2]
                except CheckFailure:
                    return None

            return _udp_exchange(
                send, recv, match, make_payload, count=count, timeout=per_probe
            )
        finally:
            udp_sock.close()

    sock = socket.socket(
        socket.AF_INET6 if ":" in address else socket.AF_INET,
        socket.SOCK_DGRAM,
    )
    try:
        if ctx.bind_ip and sock.family == socket.AF_INET:
            sock.bind((ctx.bind_ip, 0))
        sock.settimeout(per_probe)
        send = lambda payload: sock.sendto(payload, (address, port))  # noqa: E731

        def recv(_wait: float) -> bytes | None:
            try:
                return sock.recvfrom(65535)[0]
            except socket.timeout:
                return None
            except OSError:
                return None

        return _udp_exchange(
            send, recv, match, make_payload, count=count, timeout=per_probe
        )
    finally:
        sock.close()


def _stun_probe(_index: int) -> tuple[bytes, bytes]:
    txid = os.urandom(12)
    return struct.pack("!HHI", 0x0001, 0, 0x2112A442) + txid, txid


def _stun_match(answer: bytes, marker: bytes) -> bool:
    # STUN header: type(2) length(2) magic cookie(4) transaction id(12).
    return (
        len(answer) >= 20
        and answer[8:20] == marker
        and struct.unpack("!H", answer[0:2])[0] == 0x0101
    )


def check_dns(
    task: Task,
    ctx: CheckContext,
    proxy: ProxyHandle | None,
    timeout: float,
    *,
    tcp: bool,
) -> CheckResult:
    started = time.monotonic()
    name = parse_domain_target(task.target)
    errors: list[str] = []
    for resolver in PUBLIC_DNS_RESOLVERS:
        if not is_public_address(resolver):
            continue
        try:
            if proxy is None:
                if tcp:
                    _dns_tcp_direct(resolver, name, timeout, ctx.bind_ip)
                else:
                    _dns_udp_direct(resolver, name, timeout, ctx.bind_ip)
            elif tcp:
                sock = socks5_open(
                    proxy.host, proxy.port, resolver, 53, timeout
                )
                try:
                    _dns_tcp_socket(sock, name, timeout)
                finally:
                    sock.close()
            else:
                udp_sock, relay = socks5_udp_associate(
                    proxy.host, proxy.port, timeout
                )
                try:
                    txid, query = _dns_query(name)
                    relay_started = time.monotonic()
                    _socks_udp_send(udp_sock, relay, resolver, 53, query)
                    data = b""
                    deadline = relay_started + timeout
                    while True:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise CheckFailure("timeout")
                        _host, _port, data = _socks_udp_recv(udp_sock, remaining)
                        if _dns_response_ok(data, txid):
                            break
                finally:
                    udp_sock.close()
            _spend(ctx, 200)
            return _result("ok", None, started)
        except CheckFailure as exc:
            errors.append(exc.reason)
            continue
    reason = "dns_failed"
    if errors and all(item == "timeout" for item in errors):
        reason = "timeout"
    return _result("fail", reason, started)


def check_https(
    task: Task,
    ctx: CheckContext,
    proxy: ProxyHandle | None,
    timeout: float,
    *,
    strict: bool = False,
) -> CheckResult:
    started = time.monotonic()
    target = parse_url_target(task.target)
    status, _received, _elapsed = _http_probe(
        ctx, proxy, target, timeout, MAX_HTTP_BODY
    )
    if 200 <= status < (300 if strict else 400):
        return _result("ok", None, started)
    return _result("fail", "http_status", started)


def _first_xray_profile(document: Any) -> Mapping[str, Any] | None:
    """First usable Xray profile in a subscription document.

    Accepted shapes: one object with ``outbounds`` or a non-empty list whose
    items are objects with ``outbounds``.
    """

    if isinstance(document, Mapping):
        return document if "outbounds" in document else None
    if isinstance(document, list):
        for item in document:
            if isinstance(item, Mapping) and "outbounds" in item:
                return item
    return None


def _subscription_json(body: bytes) -> Any:
    try:
        return json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None


def check_subscription(
    task: Task,
    ctx: CheckContext,
    proxy: ProxyHandle | None,
    timeout: float,
    *,
    fallback_profile: Any = None,
) -> CheckResult:
    """Fetch the real subscription from the probe network and prove it yields a working profile.

    The subscription is fetched directly (that is the user's real view from
    the probe network), with the diagnostic HWID and a client user agent.  The first Xray
    profile from the answer is started in isolation and one HTTPS control
    request is sent through it.  ``fallback_profile`` (the effective path's
    fallback) is tried for the control when the first profile fails.

    The subscription URL (secret ``sub_id``), the HWID header, the body
    (uuids) and every profile are never logged or put into metrics.
    """

    del proxy  # the subscription itself is fetched directly on purpose
    started = time.monotonic()
    if "://" not in task.target:
        return _result("skipped", "unsupported", started)
    target = parse_url_target(task.target)
    deadline = started + timeout

    status, body = _https_get(
        ctx,
        target,
        timeout,
        MAX_SUBSCRIPTION_BODY,
        headers={
            "X-HWID": SUBSCRIPTION_HWID,
            "User-Agent": SUBSCRIPTION_USER_AGENT,
        },
    )
    if status != 200:
        return _result("fail", "http_status", started)
    profile = _first_xray_profile(_subscription_json(body))
    if profile is None:
        return _result("fail", "invalid_subscription", started)

    candidates: list[Any] = [profile]
    if fallback_profile is not None:
        candidates.append(fallback_profile)

    control = parse_url_target(SUBSCRIPTION_CONTROL_TARGET)
    last_reason = "process_failed"
    for candidate in candidates:
        remaining = deadline - time.monotonic()
        if remaining <= MIN_CONTROL_BUDGET_S:
            last_reason = "timeout"
            break
        try:
            with _profile_process(
                candidate, ctx, start_timeout=min(PROCESS_START_TIMEOUT, remaining)
            ) as control_proxy:
                control_status, _received, _elapsed = _http_probe(
                    ctx,
                    control_proxy,
                    control,
                    min(timeout, remaining),
                    MAX_HTTP_BODY,
                )
        except CheckFailure as exc:
            last_reason = exc.reason
            continue
        if 200 <= control_status < 400:
            return _result("ok", None, started)
        last_reason = "http_status"
    return _result("fail", last_reason, started)


def check_tcp(
    task: Task,
    ctx: CheckContext,
    proxy: ProxyHandle | None,
    timeout: float,
) -> CheckResult:
    started = time.monotonic()
    if "://" in task.target:
        parsed = parse_url_target(task.target)
        host, port = parsed.host, parsed.port
    else:
        host, port = parse_host_port(task.target, 443)
    sock = _open_tcp(host, port, timeout, ctx, proxy)
    sock.close()
    return _result("ok", None, started)


def check_udp_control(
    task: Task,
    ctx: CheckContext,
    proxy: ProxyHandle | None,
    timeout: float,
) -> CheckResult:
    started = time.monotonic()
    host, port = parse_host_port(task.target, 53)
    address = resolve_public(host)[0]
    per_probe = max(0.2, min(UDP_PROBE_TIMEOUT, timeout / 8))

    if port == 53:
        make_payload = lambda index: _dns_probe("example.com")  # noqa: E731
        match = _dns_marker_match
    else:
        # Any answer proves the UDP path end to end; the payload is opaque.
        make_payload = lambda index: (  # noqa: E731
            b"ESPD" + struct.pack("!I", index),
            b"",
        )
        match = lambda answer, marker: True  # noqa: E731

    metrics = _udp_exchange_any(
        ctx,
        proxy,
        address,
        port,
        make_payload,
        match,
        timeout=timeout,
        per_probe=per_probe,
        count=3,
    )
    _spend(ctx, 128)
    if metrics["loss_pct"] >= 100.0:
        return _result("fail", "udp_failed", started, **metrics)
    return _result("ok", None, started, **metrics)


def check_udp_synthetic(
    task: Task,
    ctx: CheckContext,
    proxy: ProxyHandle | None,
    timeout: float,
    *,
    video: bool,
) -> CheckResult:
    started = time.monotonic()
    default_port = 3478 if video else 19302
    host, port = parse_host_port(task.target, default_port)
    address = resolve_public(host)[0]
    per_probe = max(0.2, min(UDP_PROBE_TIMEOUT, timeout / 8))

    if port == 53:
        make_payload = lambda index: _dns_probe("example.com")  # noqa: E731
        match = _dns_marker_match
    else:
        make_payload = _stun_probe
        match = _stun_match

    metrics = _udp_exchange_any(
        ctx,
        proxy,
        address,
        port,
        make_payload,
        match,
        timeout=timeout,
        per_probe=per_probe,
        count=UDP_PROBE_COUNT,
    )
    _spend(ctx, 256)
    if metrics["loss_pct"] >= 100.0:
        return _result("fail", "udp_failed", started, **metrics)
    return _result("ok", None, started, **metrics)


def check_mtu(
    task: Task,
    ctx: CheckContext,
    proxy: ProxyHandle | None,
    timeout: float,
) -> CheckResult:
    started = time.monotonic()
    if proxy is not None:
        # The loopback socket to the proxy hides the tunnel's path MTU.
        return _result("skipped", "unsupported", started)
    host, port = parse_host_port(task.target, 443)
    sock = _open_tcp(host, port, timeout, ctx, proxy)
    try:
        if sock.family == socket.AF_INET6:
            mtu = sock.getsockopt(socket.IPPROTO_IPV6, _IPV6_MTU)
        else:
            mtu = sock.getsockopt(socket.IPPROTO_IP, _IP_MTU)
    except OSError:
        return _result("skipped", "unsupported", started)
    finally:
        sock.close()
    if mtu <= 0:
        return _result("error", "connect_failed", started)
    return _result("ok", None, started, mtu_bytes=float(mtu))


def check_speed(
    task: Task,
    ctx: CheckContext,
    proxy: ProxyHandle | None,
    timeout: float,
) -> CheckResult:
    started = time.monotonic()
    target = parse_url_target(task.target)
    available = ctx.budget.remaining() if ctx.budget is not None else MAX_SPEED_BYTES
    allowance = int(min(MAX_SPEED_BYTES, available))
    if allowance < MIN_SPEED_BYTES:
        return _result("skipped", "budget_exceeded", started)
    _status, received, elapsed = _http_probe(
        ctx,
        proxy,
        target,
        timeout,
        allowance,
        max_seconds=min(MAX_SPEED_SECONDS, timeout),
    )
    if received < 1024 or elapsed <= 0:
        return _result("fail", "connect_failed", started)
    throughput = received * 8.0 / elapsed
    return _result("ok", None, started, throughput_bps=round(throughput, 1))


def _check_vpn_probe(
    task: Task,
    ctx: CheckContext,
    proxy: ProxyHandle | None,
    timeout: float,
) -> CheckResult:
    """Profile process is up; prove it carries TCP/HTTPS/DNS traffic."""

    started = time.monotonic()
    target_text = task.target if "://" in task.target else DEFAULT_HTTPS_TARGET
    try:
        target = parse_url_target(target_text)
    except CheckFailure:
        target = parse_url_target(DEFAULT_HTTPS_TARGET)
    status, _received, _elapsed = _http_probe(
        ctx, proxy, target, timeout, MAX_HTTP_BODY
    )
    if not 200 <= status < 400:
        return _result("fail", "http_status", started)
    resolver = PUBLIC_DNS_RESOLVERS[0]
    name = "example.com"
    if proxy is not None:
        sock = socks5_open(proxy.host, proxy.port, resolver, 53, timeout)
        try:
            _dns_tcp_socket(sock, name, timeout)
        finally:
            sock.close()
    else:
        _dns_tcp_direct(resolver, name, timeout, ctx.bind_ip)
    _spend(ctx, 300)
    return _result("ok", None, started)


# ---------------------------------------------------------------------------
# dispatch
# ---------------------------------------------------------------------------


def _dispatch_check(
    task: Task,
    ctx: CheckContext,
    timeout: float,
    profile_override: Any = None,
) -> CheckResult:
    """Run the check once; ``profile_override`` replaces the task's profile."""

    if task.check == "plain_egress":
        return check_plain_egress(timeout, ctx)

    if task.check == "subscription":
        return check_subscription(
            task, ctx, None, timeout, fallback_profile=profile_override
        )

    proxy_cm: contextlib.AbstractContextManager[ProxyHandle | None]
    if task.profile_id is None:
        proxy_cm = contextlib.nullcontext(None)
    elif profile_override is not None:
        proxy_cm = _profile_process(profile_override, ctx)
    else:
        proxy_cm = profile_proxy(task.profile_id, ctx)

    with proxy_cm as proxy:
        if task.check == "dns":
            return check_dns(task, ctx, proxy, timeout, tcp=False)
        if task.check == "dns_tcp":
            return check_dns(task, ctx, proxy, timeout, tcp=True)
        if task.check == "https":
            return check_https(task, ctx, proxy, timeout)
        if task.check == "site":
            return check_https(task, ctx, proxy, timeout)
        if task.check == "tcp":
            return check_tcp(task, ctx, proxy, timeout)
        if task.check == "udp":
            return check_udp_control(task, ctx, proxy, timeout)
        if task.check in ("udp_voice", "voice", "loss", "jitter"):
            return check_udp_synthetic(task, ctx, proxy, timeout, video=False)
        if task.check in ("udp_video", "video"):
            return check_udp_synthetic(task, ctx, proxy, timeout, video=True)
        if task.check == "mtu":
            return check_mtu(task, ctx, proxy, timeout)
        if task.check == "speed":
            return check_speed(task, ctx, proxy, timeout)
        if task.check in ("vpn", "xhttp", "hysteria", "hysteria2"):
            return _check_vpn_probe(task, ctx, proxy, timeout)
        raise CheckFailure("unsupported")


def _attempt(
    task: Task,
    ctx: CheckContext,
    timeout: float,
    profile_override: Any = None,
) -> CheckResult:
    started = time.monotonic()
    try:
        return _dispatch_check(task, ctx, timeout, profile_override)
    except BudgetExceeded:
        return _result("skipped", "budget_exceeded", started)
    except CheckFailure as exc:
        return _result(exc.outcome, exc.reason, started)
    except socket.timeout:
        return _result("fail", "timeout", started)
    except subprocess.SubprocessError:
        return _result("error", "process_failed", started)
    except Exception:  # noqa: BLE001 - a sensor must never die from one check
        LOG.exception("check %s crashed", task.task_id)
        return _result("error", "internal_error", started)


def _fallback_profile(task: Task, ctx: CheckContext) -> Any | None:
    """The effective path's fallback profile object, if one is configured."""

    if task.path != "effective" or task.profile_id is None:
        return None
    profile = ctx.profiles.get(task.profile_id)
    if not isinstance(profile, Mapping):
        return None
    fallback = profile.get("fallback")
    if isinstance(fallback, Mapping) and fallback:
        return dict(fallback)
    return None


def run_task_check(task: Task, ctx: CheckContext) -> CheckResult:
    """Execute one task and always return a valid result.

    On the ``effective`` path a failed check is retried once through the
    profile's ``fallback`` within the remaining timeout; a successful fallback
    turns the result into ``ok``.

    Never raises: unexpected failures become ``error``/``internal_error``.
    """

    started = time.monotonic()
    timeout = float(task.timeout_s)
    result = _attempt(task, ctx, timeout)
    if result.outcome == "fail" or result.reason == "proxy_failed":
        fallback = _fallback_profile(task, ctx)
        remaining = timeout - (time.monotonic() - started)
        if fallback is not None and remaining > MIN_CONTROL_BUDGET_S:
            LOG.info(
                "check %s failed (%s), retrying through the fallback profile",
                task.task_id,
                result.reason,
            )
            retry = _attempt(task, ctx, remaining, profile_override=fallback)
            if retry.outcome == "ok":
                return retry
    return result
