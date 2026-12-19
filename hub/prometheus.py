"""Prometheus text exposition formatter for quorum snapshots."""

from __future__ import annotations

from typing import Any


def _esc(val: Any) -> str:
    return str(val or "").replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def render_prometheus(snapshot: dict[str, Any]) -> str:
    lines: list[str] = [
        "# HELP edge_sensor_service_state Quorum service state (1 for active state).",
        "# TYPE edge_sensor_service_state gauge",
        f'edge_sensor_service_state{{state="{_esc(snapshot["service_state"])}"}} 1',
        "# HELP edge_sensor_confidence Quorum confidence level (high/low/none).",
        "# TYPE edge_sensor_confidence gauge",
        f'edge_sensor_confidence{{level="{_esc(snapshot["confidence"])}"}} 1',
        "# HELP edge_sensor_active_groups Verified independent groups currently voting.",
        "# TYPE edge_sensor_active_groups gauge",
        f'edge_sensor_active_groups {int(snapshot["active_groups_count"])}',
        "# HELP edge_sensor_groups_total Total independent groups registered.",
        "# TYPE edge_sensor_groups_total gauge",
        f'edge_sensor_groups_total {int(snapshot["groups_total"])}',
        "# HELP edge_sensor_incidents_open Currently open quorum incidents.",
        "# TYPE edge_sensor_incidents_open gauge",
        f'edge_sensor_incidents_open {len(snapshot.get("open_incidents") or [])}',
        "# HELP edge_sensor_up 1 when sensor is online, 0 otherwise.",
        "# TYPE edge_sensor_up gauge",
        "# HELP edge_sensor_warmup_ready 1 when sensor completed warmup.",
        "# TYPE edge_sensor_warmup_ready gauge",
    ]
    for s in snapshot.get("sensors") or []:
        up = 1 if s["state"] == "online" else 0
        warm = 1 if s["warmup_ready"] else 0
        lines.append(
            f'edge_sensor_up{{sensor="{_esc(s["sensor"])}",isp="{_esc(s["isp"])}",'
            f'net_type="{_esc(s["net_type"])}",state="{_esc(s["state"])}"}} {up}'
        )
        lines.append(
            f'edge_sensor_warmup_ready{{sensor="{_esc(s["sensor"])}"}} {warm}'
        )

    lines.extend(
        [
            "# HELP edge_sensor_check_success_ratio Fraction of successful valid checks.",
            "# TYPE edge_sensor_check_success_ratio gauge",
        ]
    )
    for ch in snapshot.get("checks") or []:
        if ch["success_ratio"] is not None:
            lines.append(
                f'edge_sensor_check_success_ratio{{target_id="{_esc(ch["target_id"])}",'
                f'check="{_esc(ch["check"])}",path="{_esc(ch["path"])}"}} '
                f'{ch["success_ratio"]:.4f}'
            )

    return "\n".join(lines) + "\n"
