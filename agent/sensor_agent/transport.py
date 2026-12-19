"""HTTPS transport to the primary/secondary hub.

Deliberately built on :mod:`http.client` (standard library only):

* ``Authorization: Bearer <token>`` is set on every request and the token is
  never logged, never included in exceptions and hidden in ``repr()``.
* Failover goes to the second node on a timeout / connection error / 5xx.
* The caller owns the main loop; :class:`Backoff` provides exponential backoff
  with jitter and :func:`parse_retry_after` honours ``429 Retry-After``.
* Status mapping follows the contract: 400/422 -> drop the record,
  401/403 -> stop tasks, 409 -> isolate the record, 429 -> wait.

No ``urllib`` proxy autodetection: sensors talk to the hub directly.
"""

from __future__ import annotations

import http.client
import json
import logging
import random
import ssl
import time
from dataclasses import dataclass
from datetime import timezone
from email.utils import parsedate_to_datetime
from typing import Any, Mapping, Sequence
from urllib.parse import urlsplit

from . import __version__

LOG = logging.getLogger(__name__)

MAX_RESPONSE_BYTES = 1024 * 1024
DEFAULT_RETRY_AFTER_S = 30.0
MAX_RETRY_AFTER_S = 3600.0
ACCEPTED_RESULT_STATUSES = frozenset({"accepted", "history_only", "duplicate"})


# ---------------------------------------------------------------------------
# exceptions
# ---------------------------------------------------------------------------


class TransportError(Exception):
    """Base class for hub transport problems."""


class ServerUnavailable(TransportError):
    """Every hub node was unreachable or answered 5xx."""


class ProtocolError(TransportError):
    """Unexpected status code or malformed hub response."""


class AuthError(TransportError):
    """401/403: stop tasks until access is renewed."""


class ConflictError(TransportError):
    """409: the same result_id was seen with different content."""

    def __init__(self, result_id: str | None = None) -> None:
        super().__init__("hub isolated the record (409 conflict)")
        self.result_id = result_id


class InvalidRecordError(TransportError):
    """400/422: the record is invalid and must be dropped."""


class RateLimited(TransportError):
    """429: hub asked us to slow down."""

    def __init__(self, retry_after_s: float) -> None:
        # Never busy-loop on a zero/past Retry-After.
        retry_after_s = max(1.0, float(retry_after_s))
        super().__init__(f"rate limited, retry after {retry_after_s:.0f}s")
        self.retry_after_s = retry_after_s


class _NetworkFailure(TransportError):
    """Connection-level failure against one node."""


# ---------------------------------------------------------------------------
# responses, retry helpers
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Response:
    status: int
    headers: Mapping[str, str]
    body: bytes
    url: str


@dataclass(frozen=True)
class ConfigResponse:
    not_modified: bool
    etag: str | None
    body: bytes | None


def parse_retry_after(value: str | None, now: float | None = None) -> float:
    """Parse ``Retry-After`` (seconds or HTTP date) into a bounded delay."""

    if not value:
        return DEFAULT_RETRY_AFTER_S
    text = value.strip()
    try:
        seconds = float(text)
    except ValueError:
        try:
            moment = parsedate_to_datetime(text)
        except (TypeError, ValueError):
            return DEFAULT_RETRY_AFTER_S
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=timezone.utc)
        seconds = moment.timestamp() - (time.time() if now is None else now)
    if seconds != seconds:  # NaN
        return DEFAULT_RETRY_AFTER_S
    return min(MAX_RETRY_AFTER_S, max(0.0, seconds))


class Backoff:
    """Exponential backoff with jitter (capped)."""

    def __init__(
        self,
        base: float = 1.0,
        factor: float = 2.0,
        cap: float = 300.0,
        jitter: float = 0.5,
        rng: random.Random | None = None,
    ) -> None:
        if base <= 0 or factor < 1 or cap <= 0 or not 0 <= jitter < 1:
            raise ValueError("invalid backoff parameters")
        self._base = base
        self._factor = factor
        self._cap = cap
        self._jitter = jitter
        self._rng = rng or random.Random()

    def delay(self, attempt: int) -> float:
        raw = min(self._cap, self._base * (self._factor ** max(0, int(attempt))))
        low = max(0.1, raw * (1.0 - self._jitter))
        return self._rng.uniform(low, raw)


# ---------------------------------------------------------------------------
# client
# ---------------------------------------------------------------------------


class HubClient:
    """Minimal, dependency-free hub client with node failover."""

    def __init__(
        self,
        base_urls: Sequence[str],
        token: str,
        *,
        timeout: float = 20.0,
        agent_version: str = __version__,
        ssl_context: ssl.SSLContext | None = None,
        rng: random.Random | None = None,
    ) -> None:
        urls = tuple(url.rstrip("/") for url in base_urls)
        if not urls:
            raise ValueError("at least one hub URL is required")
        for url in urls:
            parsed = urlsplit(url)
            if parsed.scheme not in ("http", "https") or not parsed.hostname:
                raise ValueError("hub URLs must be absolute http(s) URLs")
        if not token:
            raise ValueError("hub token is required")
        self._urls = urls
        self._token = token
        self._timeout = float(timeout)
        self._agent_version = agent_version
        self._ssl_context = ssl_context or ssl.create_default_context()
        self._rng = rng or random.Random()
        self._preferred = 0

    def __repr__(self) -> str:  # never leak the token
        return f"HubClient(urls={self._urls!r}, token=<redacted>)"

    @property
    def urls(self) -> tuple[str, ...]:
        return self._urls

    # -- internals ----------------------------------------------------------

    def _headers(self, extra: Mapping[str, str] | None = None) -> dict[str, str]:
        headers = {
            "Authorization": f"Bearer {self._token}",
            "Accept": "application/json",
            "User-Agent": f"edge-sensor/{self._agent_version}",
            "Connection": "close",
        }
        if extra:
            headers.update(extra)
        return headers

    def _request_once(
        self,
        base: str,
        method: str,
        path: str,
        body: bytes | None,
        headers: Mapping[str, str],
    ) -> Response:
        parsed = urlsplit(base)
        host = parsed.hostname or ""
        if parsed.scheme == "https":
            conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                host,
                parsed.port or 443,
                timeout=self._timeout,
                context=self._ssl_context,
            )
        else:
            conn = http.client.HTTPConnection(
                host, parsed.port or 80, timeout=self._timeout
            )
        try:
            conn.request(method, path, body=body, headers=dict(headers))
            raw = conn.getresponse()
            data = raw.read(MAX_RESPONSE_BYTES + 1)
            if len(data) > MAX_RESPONSE_BYTES:
                raise ProtocolError("hub response is too large")
            return Response(
                status=raw.status,
                headers={key.lower(): value for key, value in raw.getheaders()},
                body=data,
                url=f"{base}{path}",
            )
        except ProtocolError:
            raise
        except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
            raise _NetworkFailure(f"{exc.__class__.__name__}: {exc}") from None
        finally:
            conn.close()

    def request(
        self,
        method: str,
        path: str,
        *,
        body: bytes | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> Response:
        """Perform a request, failing over to the other node when needed."""

        order = list(range(len(self._urls)))
        if self._preferred:
            order = order[self._preferred :] + order[: self._preferred]
        failures: list[str] = []
        for index in order:
            base = self._urls[index]
            try:
                response = self._request_once(
                    base, method, path, body, headers or self._headers()
                )
            except _NetworkFailure as exc:
                failures.append(f"{base}: {exc}")
                LOG.warning("hub node unreachable: %s", base)
                continue
            if response.status >= 500:
                failures.append(f"{base}: HTTP {response.status}")
                LOG.warning("hub node answered HTTP %s: %s", response.status, base)
                continue
            self._preferred = index
            return response
        detail = "; ".join(failures[-3:]) or "no nodes configured"
        raise ServerUnavailable(f"all hub nodes are unavailable ({detail})")

    @staticmethod
    def _json(response: Response, what: str) -> dict[str, Any]:
        try:
            data = json.loads(response.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ProtocolError(f"malformed {what} response from the hub") from None
        if not isinstance(data, dict):
            raise ProtocolError(f"malformed {what} response from the hub")
        return data

    @staticmethod
    def _raise_for_status(
        status: int, response: Response, *, result_id: str | None = None
    ) -> None:
        if status in (401, 403):
            raise AuthError(f"hub denied access (HTTP {status})")
        if status == 429:
            raise RateLimited(parse_retry_after(response.headers.get("retry-after")))
        if status == 409:
            raise ConflictError(result_id)
        if status in (400, 422):
            raise InvalidRecordError(f"hub rejected the record (HTTP {status})")
        if status == 404:
            raise ProtocolError("hub endpoint not found (HTTP 404)")
        raise ProtocolError(f"unexpected hub response (HTTP {status})")

    # -- API v1 -------------------------------------------------------------

    def get_config(self, etag: str | None = None) -> ConfigResponse:
        """GET /v1/config.  304 keeps the previous revision and its expiry."""

        headers = self._headers({"If-None-Match": etag} if etag else None)
        response = self.request("GET", "/v1/config", headers=headers)
        if response.status == 304:
            return ConfigResponse(not_modified=True, etag=etag, body=None)
        if response.status == 200:
            return ConfigResponse(
                not_modified=False,
                etag=response.headers.get("etag"),
                body=response.body,
            )
        self._raise_for_status(response.status, response)
        raise AssertionError("unreachable")  # pragma: no cover

    def post_heartbeat(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        """POST /v1/heartbeat.  Returns server_time/config_rev/recheck_ids."""

        body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode(
            "utf-8"
        )
        headers = self._headers({"Content-Type": "application/json"})
        response = self.request("POST", "/v1/heartbeat", body=body, headers=headers)
        if response.status != 200:
            self._raise_for_status(response.status, response)
        data = self._json(response, "heartbeat")

        server_time = data.get("server_time")
        if server_time is not None and not isinstance(server_time, str):
            raise ProtocolError("heartbeat: server_time must be a string")
        config_rev = data.get("config_rev")
        if config_rev is not None and not isinstance(config_rev, str):
            raise ProtocolError("heartbeat: config_rev must be a string or null")
        recheck_ids = data.get("recheck_ids", [])
        if not isinstance(recheck_ids, list) or not all(
            isinstance(item, str) for item in recheck_ids
        ):
            raise ProtocolError("heartbeat: recheck_ids must be a list of strings")
        return data

    def post_result(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        """POST /v1/results.  One result per request."""

        result_id = payload.get("result_id")
        if not isinstance(result_id, str) or not result_id:
            raise ValueError("result payload has no result_id")
        body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode(
            "utf-8"
        )
        headers = self._headers({"Content-Type": "application/json"})
        response = self.request("POST", "/v1/results", body=body, headers=headers)
        if response.status != 200:
            self._raise_for_status(response.status, response, result_id=result_id)
        data = self._json(response, "results")
        echoed_id = data.get("result_id")
        if echoed_id is not None and echoed_id != result_id:
            raise ProtocolError("results: hub echoed a different result_id")
        status = data.get("status")
        if status not in ACCEPTED_RESULT_STATUSES:
            raise ProtocolError("results: unknown acceptance status")
        return data
