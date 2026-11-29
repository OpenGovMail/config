# ClamAV Prometheus Exporter (Go)

Prometheus exporter for ClamAV, written in Go. It replaced the original
Python `exporter.py` (`OpenGovMail/OpenGovMail#291`).

## Why Go

A single large Python file was harder to maintain and heavier at runtime.
The Go version keeps the same metrics and removes the `python:3.11-slim`
dependency (static binary on `alpine`, non-root, ~22MB image vs 198MB base).

## Endpoints and metrics

Endpoints:

- `GET /metrics` -> `200 text/plain; version=0.0.4`, 13 metrics
- `GET /health` -> `200 OK`
- other methods on those paths -> `405`
- any other path -> `404`

Metrics: `clamav_up`, `clamav_state`, `clamav_pools_total`,
`clamav_threads_live`, `clamav_threads_idle`, `clamav_queue_items`,
`clamav_memory_heap_mb`, `clamav_memory_used_mb`, `clamav_signature_version`,
`clamav_version{version="x.y.z"}`, `clamav_viruses_found_total`,
`clamav_files_scanned_total`, `clamav_database_updated`.

Connection: after the startup delay, probe Unix sockets
`/var/run/clamav/clamd.ctl`, `clamd.sock`, `clamd.socket`, `/tmp/clamd.socket`,
fallback to TCP `CLAMAV_TCP_HOST:CLAMAV_TCP_PORT` (`clamav:3310`), `z<CMD>\0`
protocol, 5s timeout. Logs: `/var/log/clamav/clamd.log` and `freshclam.log`
(with `/var/log/` fallbacks).

`clamav_up` is `1` only when clamd answers `STATS`. (The old Python exporter
always reported `1`.)

## Running as non-root

The image runs as `appuser` (uid 100, gid 101). The mounted ClamAV log files
and the clamd Unix socket (if used) must be readable by that user. If a log
file exists but cannot be read, the exporter logs
`Warning: cannot read log file ...` and the log-based metrics report `0`.

## Build and run

```bash
go build -o clamav-exporter .
STARTUP_DELAY_SECONDS=0 ./clamav-exporter
curl -s localhost:9810/health
curl -s localhost:9810/metrics
```

Environment:

| Variable | Default | Purpose |
|---|---|---|
| `CLAMAV_TCP_HOST` | `clamav` | TCP fallback host |
| `CLAMAV_TCP_PORT` | `3310` | TCP fallback port |
| `EXPORTER_PORT` | `9810` | HTTP listen port |
| `STARTUP_DELAY_SECONDS` | `10` | Wait for ClamAV, set `0` for tests |

Tests:

```bash
go test ./...
go vet ./...
```

Docker:

```bash
docker build -t opengovmail-clamav-exporter .
docker run --rm -p 9810:9810 \
  -v clamav_logs:/var/log/clamav:ro \
  opengovmail-clamav-exporter
```

## Memory comparison (measured 2026-09-10, no ClamAV backend reachable)

Method: host process RSS via `ps -o rss` idle after one `/metrics` scrape,
then again after 50 consecutive scrapes. Both exporters in the same
no-backend condition (connection failures logged, metrics still served).

| Metric | Python (`exporter.py` on `python3`) | Go (this exporter) |
|---|---|---|
| Docker image size | `python:3.11-slim` base 198MB | `opengovmail-clamav-exporter` 27.1MB (21.6MB after base image update) |
| Process RSS idle | 23,512 KB (~23.0 MB) | 10,084 KB (~9.8 MB) |
| Process RSS after 50 scrapes | 23,512 KB (~23.0 MB) | 10,912 KB (~10.7 MB) |

Result: Go uses ~57% less resident memory and the image is ~86% smaller.
No GNU `/usr/bin/time` on the test host, so `ps` RSS was used instead.
