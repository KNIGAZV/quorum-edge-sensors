"""Zero-dependency HTTP server for the quorum edge sensor hub.

Endpoints:
  GET  /v1/config     (Bearer sensor token, supports If-None-Match / 304)
  POST /v1/heartbeat  (Bearer sensor token)
  POST /v1/results    (Bearer sensor token, idempotent by result_id)
  GET  /v1/status     (JSON quorum snapshot)
  GET  /metrics       (Prometheus exposition format)
"""

from __future__ import annotations

import argparse
import json
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .prometheus import render_prometheus
from .quorum import evaluate_quorum
from .storage import HubStorage

MAX_BODY_BYTES = 1_048_576


def make_handler(storage: HubStorage) -> type[BaseHTTPRequestHandler]:
    class HubHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 15

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(
            self,
            status: int,
            payload: dict[str, Any],
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            if int(status) >= 400:
                self.send_header("Connection", "close")
                self.close_connection = True
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _bearer_sensor(self) -> dict[str, Any] | None:
            auth = self.headers.get("Authorization") or ""
            if not auth.startswith("Bearer "):
                return None
            return storage.auth_sensor(auth[7:].strip())

        def _read_json(self) -> dict[str, Any] | None:
            if self.headers.get("Transfer-Encoding"):
                return None
            raw_len = self.headers.get("Content-Length") or "0"
            try:
                length = int(raw_len)
            except ValueError:
                return None
            if length < 0 or length > MAX_BODY_BYTES:
                return None
            raw = self.rfile.read(length) if length else b"{}"
            if length and len(raw) < length:
                return None
            try:
                obj = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                return None
            return obj if isinstance(obj, dict) else None

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if path == "/v1/config":
                sensor = self._bearer_sensor()
                if sensor is None:
                    self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "unauthorized"})
                    return
                etag, cfg = storage.build_sensor_config(sensor)
                if (self.headers.get("If-None-Match") or "").strip() == etag:
                    self.send_response(HTTPStatus.NOT_MODIFIED)
                    self.send_header("ETag", etag)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self._send_json(HTTPStatus.OK, cfg, {"ETag": etag})
                return

            if path == "/v1/status":
                snap = evaluate_quorum(storage)
                self._send_json(HTTPStatus.OK, snap)
                return

            if path == "/metrics":
                snap = evaluate_quorum(storage)
                body = render_prometheus(snap).encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            sensor = self._bearer_sensor()
            if sensor is None:
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "unauthorized"})
                return
            payload = self._read_json()
            if payload is None:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid json"})
                return

            if path == "/v1/heartbeat":
                boot_id = payload.get("boot_id")
                agent_version = payload.get("agent_version")
                config_rev = payload.get("config_rev")
                if not isinstance(boot_id, str) or not boot_id.strip() or len(boot_id) > 128:
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "boot_id required"})
                    return
                if agent_version is not None and (not isinstance(agent_version, str) or len(agent_version) > 64):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid agent_version"})
                    return
                if config_rev is not None and (not isinstance(config_rev, str) or len(config_rev) > 64):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid config_rev"})
                    return
                resp = storage.record_heartbeat(
                    sensor["sensor_id"],
                    boot_id=boot_id.strip(),
                    agent_version=agent_version,
                    config_rev=config_rev,
                )
                self._send_json(HTTPStatus.OK, resp)
                return

            if path == "/v1/results":
                required = (
                    "result_id",
                    "boot_id",
                    "cycle_id",
                    "config_rev",
                    "task_id",
                    "measured_at",
                    "outcome",
                )
                if any(k not in payload for k in required):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "missing fields"})
                    return
                if payload["outcome"] not in ("ok", "fail", "skipped"):
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid outcome"})
                    return
                status_tag, resp = storage.record_result(sensor["sensor_id"], payload)
                if status_tag == "invalid":
                    self._send_json(HTTPStatus.BAD_REQUEST, resp)
                    return
                if status_tag == "conflict":
                    self._send_json(HTTPStatus.CONFLICT, resp)
                    return
                self._send_json(HTTPStatus.OK, resp)
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "not found"})

    return HubHandler


def main() -> None:
    parser = argparse.ArgumentParser(description="Quorum Edge Sensor Hub")
    parser.add_argument("--db", default="hub.sqlite3", help="SQLite database path")
    parser.add_argument("--config", metavar="FILE", help="Load active config JSON file on startup")
    parser.add_argument("--host", default="127.0.0.1", help="Bind address")
    parser.add_argument("--port", type=int, default=8080, help="Listen port")
    parser.add_argument("--register", metavar="SENSOR_ID", help="Register a sensor and print token")
    parser.add_argument("--isp", default="isp-a", help="ISP name for --register")
    parser.add_argument("--net-type", default="wired", choices=("wired", "mobile"))
    parser.add_argument("--region", default="region-a", help="Region name for --register")
    parser.add_argument("--group", default=None, help="Independence group for --register")
    parser.add_argument("--daily-mb", type=int, default=500, help="Daily traffic limit in MiB")
    args = parser.parse_args()

    storage = HubStorage(args.db)
    if args.config:
        with open(args.config, "r", encoding="utf-8") as fh:
            storage.set_active_config(json.load(fh))
    if args.register:
        sensor, token = storage.register_sensor(
            args.register,
            isp=args.isp,
            net_type=args.net_type,
            region=args.region,
            independence_group=args.group,
            traffic_limit_bytes_day=args.daily_mb * 1024 * 1024,
        )
        print(f"sensor_id={sensor['sensor_id']} group={sensor['independence_group']}")
        print(f"token={token}")
        return

    server = ThreadingHTTPServer((args.host, args.port), make_handler(storage))
    print(f"quorum-edge-hub listening on http://{args.host}:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        storage.close()


if __name__ == "__main__":
    main()
