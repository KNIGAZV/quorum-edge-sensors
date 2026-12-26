# quorum-edge-sensors

Distributed quorum-based network monitoring system built for multi-ISP vantage points: Docker hosts on wired ISPs and rooted Android phones on cellular networks.

> AI is my coding tool - I decide what to build, test and debug.

## Why This Exists

Monitoring a service or VPN from a single host produces constant false alarms whenever a local ISP glitches, a router reboots, or one mobile carrier throttles a port.

`quorum-edge-sensors` solves this with three pieces:

1. **Quorum Hub (`hub/`):** zero-dependency Python 3.11+ collector with SQLite storage, independence-group quorum, plain-internet control gating, `isp_limited` classification, and a `/metrics` Prometheus endpoint.
2. **Autonomous Edge Agent (`agent/`):** zero-dependency Python 3.11+ probe runner packaged as a non-root, read-only multi-arch (`linux/amd64`, `linux/arm64`) Docker image with local SQLite offline queueing, multi-hub failover, daily traffic budgeting, and isolated `xray`/`hysteria2` tunnel probes.
3. **Android Cellular Sensor (`android-mobile-sensor/`):** Magisk + Debian chroot supervisor using Linux UID policy routing (`ip rule uidrange`) to pin all probes strictly to the cellular interface (`ccmni*`/`rmnet*`) with an `unreachable` kill-switch against Wi-Fi leaks.

```text
  [Wired ISP A: Docker] ----\
  [Wired ISP B: Docker] -----+--> [Quorum Hub] --> /v1/status (JSON)
  [Mobile ISP C: Android] --/     (>=2 groups) --> /metrics   (Prometheus)
         |
         +--> UID 2990: probes -> cellular only (kill-switch on drop)
                        hub    -> Wi-Fi (optional split-control)
```

## Quick Start

### 1. Run the Hub

#### Option A: Full stack (Hub + Prometheus + Grafana)

```bash
docker compose up -d
```

- Hub API: `http://127.0.0.1:8080/v1/status`
- Metrics: `http://127.0.0.1:8080/metrics`
- Prometheus: `http://127.0.0.1:9090`
- Grafana: `http://127.0.0.1:3000` (default login `admin` / `admin`; override with `GRAFANA_ADMIN_PASSWORD`)

Register a sensor inside the running hub container:

```bash
docker compose exec hub python3 -m hub.server --db /data/hub.sqlite3 --register sensor-a --isp isp-a --region r1
```

#### Option B: Standalone Python process

```bash
python3 -m hub.server --db hub.sqlite3 --register sensor-a --isp isp-a --region r1
python3 -m hub.server --db hub.sqlite3 --host 127.0.0.1 --port 8080
# Optional: load custom tasks/profiles from JSON via --config config.json
```

Place a TLS reverse proxy (such as Caddy or nginx) in front of the hub when accepting remote sensors over HTTPS.

Check quorum status and Prometheus metrics:

```bash
curl -s http://127.0.0.1:8080/v1/status | python3 -m json.tool
curl -s http://127.0.0.1:8080/metrics
```

### 2. Run a Wired Sensor (Docker)

```bash
# Create token file and state directory owned by the container user (UID 10001)
sudo install -d -o 10001 -g 10001 -m 0750 /etc/edge-sensor /var/lib/edge-sensor
# Write the token printed by --register into /etc/edge-sensor/token (chmod 600, chown 10001:10001)

cd agent
docker build -t edge-sensor:local .
HUB_URLS="https://hub1.example.com,https://hub2.example.com" docker compose up -d
```

### 3. Run a Cellular Sensor (Rooted Android)

See [`android-mobile-sensor/README.md`](android-mobile-sensor/README.md) for the Debian chroot + UID policy-routing setup.

## Running Tests

```bash
pytest -q
```

## Documentation

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) - quorum rules, API contract, and agent safety model.
- [`android-mobile-sensor/README.md`](android-mobile-sensor/README.md) - cellular probe isolation on Android.

## License

MIT
