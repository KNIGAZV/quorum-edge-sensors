"""Validate deployment manifests and keep Grafana PromQL aligned with the hub."""

from __future__ import annotations

import json
import re
from pathlib import Path

from hub.prometheus import render_prometheus

ROOT = Path(__file__).resolve().parent.parent


def test_compose_and_dockerfile_present() -> None:
    assert (ROOT / "docker-compose.yml").is_file()
    assert (ROOT / "hub" / "Dockerfile").is_file()
    assert (ROOT / "agent" / "Dockerfile").is_file()
    assert (ROOT / "deploy" / "prometheus" / "prometheus.yml").is_file()


def test_grafana_dashboard_metrics_match_prometheus_output() -> None:
    dashboard_path = (
        ROOT / "deploy" / "grafana" / "dashboards" / "quorum-edge-sensors.json"
    )
    dashboard = json.loads(dashboard_path.read_text(encoding="utf-8"))
    assert dashboard["title"] == "Quorum Edge Sensors"
    assert dashboard["panels"], "dashboard must contain at least one panel"

    snapshot = {
        "service_state": "ok",
        "confidence": "high",
        "active_groups_count": 2,
        "groups_total": 2,
        "open_incidents": [],
        "sensors": [
            {
                "sensor": "s1",
                "isp": "isp-a",
                "net_type": "wired",
                "state": "online",
                "warmup_ready": True,
            }
        ],
        "checks": [
            {
                "target_id": "t1",
                "check": "tcp",
                "path": "plain",
                "success_ratio": 1.0,
            }
        ],
    }
    exported_text = render_prometheus(snapshot)
    exported_metrics = set(re.findall(r"^(edge_sensor_[a-z_]+)\b", exported_text, re.M))

    referenced: set[str] = set()
    for panel in dashboard["panels"]:
        for target in panel.get("targets", []):
            referenced.update(re.findall(r"\b(edge_sensor_[a-z_]+)\b", target.get("expr", "")))

    assert referenced, "dashboard must reference edge_sensor_* metrics"
    missing = referenced - exported_metrics
    assert not missing, f"dashboard references unknown metrics: {sorted(missing)}"
