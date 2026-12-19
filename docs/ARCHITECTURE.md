# Architecture & Protocol Contract

## 1. Core Principles

1. **No single-point alerts:** a single sensor or a single independence group cannot open a service incident. Outages require confirmation from at least 2 verified independent groups in a shared time window.
2. **Independence groups:** sensors sharing the same ISP, router, or physical host belong to one `independence_group`. Only `group_verified=true` groups vote in quorum.
3. **Plain connectivity gating:** every service check lists `control_ids` (direct DNS/HTTPS/UDP probes to public targets). If a sensor's own plain internet control fails in the same cycle, its service failures for that cycle are discarded instead of polluting quorum.
4. **Warmup gating:** newly started or rebooted sensors (`boot_id` change) must stay alive for at least 180 seconds and submit at least 3 `ok` results before participating in quorum.
5. **Time-based series continuity:** a group votes `ok` or `fail` only after 2 consecutive identical outcomes separated by no more than `max(interval_s * 3, 180s)`. Single-packet blips do not flap incidents.
6. **ISP-limited classification:** if >=2 independent groups fail on the same ISP while at least 1 group on another ISP stays healthy, the incident is tagged `isp_limited=true`.

## 2. Control-Plane API

All sensor endpoints require `Authorization: Bearer <token>`. The hub stores only `sha256(token)`.

| Method | Path | Purpose |
| :--- | :--- | :--- |
| `GET` | `/v1/config` | Returns active config (`config_rev`, `expires_at`, `heartbeat_s`, `traffic_limit_bytes_day`, `profiles`, `tasks`) with `ETag`. Supports `If-None-Match` (`304 Not Modified`) and auto-renews `expires_at` past half TTL. |
| `POST` | `/v1/heartbeat` | Reports `{boot_id, agent_version, config_rev}`; returns `{config_rev, server_time, recheck_ids}`. |
| `POST` | `/v1/results` | Submits one measurement (`task_id` resolves `target_id`/`check`/`path` from active config if omitted). Idempotent by `(sensor_id, result_id)`: returns `{"status": "accepted" | "duplicate", "result_id": ...}`, conflicting payloads return `409`. |
| `GET` | `/v1/status` | Returns the current JSON quorum snapshot, sensor states, per-check ratios, and open incidents. |
| `GET` | `/metrics` | Exports Prometheus text metrics (`edge_sensor_*`). |

## 3. Agent Safety & Resilience

- **Offline queue:** measurements are persisted in a local SQLite WAL queue (`results-queue.sqlite3`) and retried with backoff when all hub nodes are unreachable.
- **Multi-hub failover:** `HUB_URLS` accepts a comma-separated list of collector URLs; the agent fails over automatically on network errors or `5xx`.
- **Daily traffic budget:** `traffic-budget.json` enforces `traffic_limit_bytes_day` across all probes, skipping checks once the daily budget is exhausted.
- **SSRF protection:** target URLs are validated and resolved before connecting; private/loopback/link-local addresses are rejected.
- **Unprivileged runtime:** the container runs as UID `10001` with a read-only root filesystem and zero Linux capabilities.
