# rproxy-sentinel

[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-3776ab)](https://www.python.org/)
[![AsyncIO TCP Proxy](https://img.shields.io/badge/Engine-AsyncIO_Proxy-0ea5e9)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

Zero-dependency, high-performance Python `asyncio` TCP Reverse Proxy & Load Balancer with active health checking, a 3-state Circuit Breaker, public IP redaction, and live JSON telemetry.

## Features

- **Pure Python 3.9+ Standard Library**: Zero third-party runtime dependencies (`asyncio`, `dataclasses`, `json`, `argparse`, `logging`, `ipaddress`, `urllib`).
- **Full-Duplex Asyncio TCP Proxy**: Non-blocking bidirectional stream forwarding with explicit connect timeouts, shared-activity idle timeouts, half-close (`EOF`) propagation, and graceful connection draining on shutdown.
- **Load Balancing Strategies**:
  - `round_robin` — even distribution across healthy, circuit-admitted backends.
  - `least_connections` — routes new connections to the backend with the fewest active connections.
- **Active Health-Check Prober**: Background `asyncio` TCP reachability prober with configurable interval, timeout, and healthy/unhealthy hysteresis thresholds.
- **3-State Circuit Breaker**: Per-backend `CLOSED` -> `OPEN` -> `HALF_OPEN` state machine with cooldown decay and bounded concurrent recovery probes.
- **Live Telemetry & CLI Status**: Built-in `asyncio` HTTP server bound to `127.0.0.1` exposing `/health`, `/metrics`, and `/status` as JSON, plus CLI `--status` querying.
- **Public IP Redaction**: Automatically redacts non-loopback public IPs as `[REDACTED-IP]` in logs and telemetry output by default.

## Quick Start

### Run via CLI flags

```bash
python -m rproxy_sentinel \
  --listen-host 127.0.0.1 --listen-port 8080 \
  --metrics-host 127.0.0.1 --metrics-port 9100 \
  --strategy round_robin \
  --backend 127.0.0.1:9001 \
  --backend 127.0.0.1:9002
```

### Run via JSON configuration file

```bash
python -m rproxy_sentinel --config config.example.json
```

### Query live telemetry

```bash
python -m rproxy_sentinel --status --metrics-url http://127.0.0.1:9100/metrics
```

Or curl `/health` and `/metrics`:

```bash
curl http://127.0.0.1:9100/health
curl http://127.0.0.1:9100/metrics
```

## Configuration (`config.example.json`)

```json
{
  "listen_host": "127.0.0.1",
  "listen_port": 8080,
  "metrics_host": "127.0.0.1",
  "metrics_port": 9100,
  "strategy": "round_robin",
  "connect_timeout": 3.0,
  "idle_timeout": 60.0,
  "shutdown_drain_timeout": 5.0,
  "buffer_size": 65536,
  "redact_public_ips": true,
  "log_level": "INFO",
  "circuit_breaker": {
    "failure_threshold": 3,
    "recovery_timeout": 10.0,
    "half_open_max_calls": 1,
    "success_threshold": 1
  },
  "health_check": {
    "enabled": true,
    "interval_seconds": 5.0,
    "timeout_seconds": 2.0,
    "unhealthy_threshold": 2,
    "healthy_threshold": 1
  },
  "backends": [
    { "name": "upstream-1", "host": "127.0.0.1", "port": 9001 },
    { "name": "upstream-2", "host": "127.0.0.1", "port": 9002 }
  ]
}
```

## Running Tests

```bash
pytest -v
```

## Author

**Abdelrahman Abouzed**
- GitHub Profile: [Abdelrahman Abouzed (`@abdelrahmanabuzed-onepice`)](https://github.com/abdelrahmanabuzed-onepice)
- Engineering Portfolio: [rproxy-sentinel Overview](https://abdelrahmanabuzed-onepice.github.io/#rproxy-sentinel)
- Related Tools: [NetSentinel Command](https://github.com/abdelrahmanabuzed-onepice/netsentinel-command) • [Network Protocol Auditor](https://github.com/abdelrahmanabuzed-onepice/network-protocol-auditor)
- LinkedIn: [Abdelrahman Abouzed on LinkedIn](https://www.linkedin.com/in/abdelrahman-abouzed/)

**بالعربية:** خادم وكيل عكسي وموازن أحمال **TCP** يعمل بـ **AsyncIO** بدون تبعيات خارجية، مع فحص الحالة الدائم وقاطع الدائرة الكهربائية وحجب العناوين العامة (`[REDACTED-IP]`).

## License

MIT — see [LICENSE](LICENSE).
