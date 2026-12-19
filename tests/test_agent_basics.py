"""Tests for the anonymized edge sensor agent and Android shell scripts."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "agent"))

from sensor_agent.checks import BudgetExceeded, TrafficBudget  # noqa: E402
from sensor_agent.config import load_local_config  # noqa: E402
from sensor_agent.queue import ResultQueue  # noqa: E402


def test_agent_local_config_parses_hub_urls(tmp_path: Path) -> None:
    tok = tmp_path / "token"
    tok.write_text("sample-token-1234567890", encoding="utf-8")
    cfg = load_local_config(
        {
            "SENSOR_TOKEN_FILE": str(tok),
            "STATE_DIR": str(tmp_path),
            "HUB_URLS": "https://hub1.example.com, https://hub2.example.com",
            "NETWORK_MODE": "host",
        }
    )
    assert cfg.hub_urls == ("https://hub1.example.com", "https://hub2.example.com")
    assert cfg.sensor_token == "sample-token-1234567890"


def test_agent_traffic_budget_enforces_daily_limit(tmp_path: Path) -> None:
    budget = TrafficBudget(1000, tmp_path / "budget.json")
    budget.spend(600)
    assert budget.remaining() == 400
    try:
        budget.spend(500)
        raise AssertionError("expected BudgetExceeded")
    except BudgetExceeded:
        pass


def test_agent_sqlite_queue_roundtrip(tmp_path: Path) -> None:
    q = ResultQueue(tmp_path)
    try:
        rec = {
            "result_id": "00000000-0000-4000-8000-000000000001",
            "boot_id": "00000000-0000-4000-8000-000000000002",
            "cycle_id": 1,
            "config_rev": "r1",
            "task_id": "ctl-https-plain",
            "target_id": "https-public",
            "check": "https",
            "path": "plain",
            "measured_at": "2026-06-01T12:00:00Z",
            "outcome": "ok",
        }
        q.enqueue(rec)
        batch = q.peek(limit=10)
        assert len(batch) == 1
        assert batch[0].result_id == rec["result_id"]
        q.ack([batch[0].result_id])
        assert q.peek(limit=10) == []
    finally:
        q.close()


def test_android_shell_scripts_syntax() -> None:
    for script in sorted((ROOT / "android-mobile-sensor").glob("*.sh")):
        proc = subprocess.run(
            ["sh", "-n", str(script)], capture_output=True, text=True, check=False
        )
        assert proc.returncode == 0, f"{script.name}: {proc.stderr}"
