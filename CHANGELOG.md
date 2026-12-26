# Changelog

All notable changes to this project will be documented in this file.

## [1.0.0] - 2026-12-26

### Added
- Non-root, read-only container image for the Quorum Hub (`hub/Dockerfile`).
- Full monitoring stack via root `docker-compose.yml` (Hub + Prometheus + Grafana).
- Pre-provisioned Prometheus scrape config (`deploy/prometheus/prometheus.yml`) and Grafana dashboard (`deploy/grafana/dashboards/quorum-edge-sensors.json`).
- Deployment config verification tests (`tests/test_deploy_configs.py`) validating dashboard JSON and ensuring every PromQL metric matches `hub.prometheus.render_prometheus()`.
- Expanded GitHub Actions workflow with shell checks, pytest, Docker build verification for both Hub and Agent images, and tagged multi-arch GHCR publishing (`v*`).

## [0.1.0] - 2026-12-19

### Added
- Initial public release: zero-dependency Quorum Hub (`hub/`), multi-arch Docker Edge Agent (`agent/`), and Android cellular UID policy-routing sensor (`android-mobile-sensor/`).
- Architecture documentation and unit/end-to-end test suite.
