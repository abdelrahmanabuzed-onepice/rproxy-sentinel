"""Runtime backend state and live telemetry metrics collection."""

from __future__ import annotations

import math
import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any, Deque, Dict, List, Optional

from .circuit_breaker import CircuitBreaker, CircuitState
from .config import BackendConfig, CircuitBreakerConfig
from .redaction import format_host, redact_text


class FixedWindowRateTracker:
    """Fixed-memory O(1) monotonic sliding-window counter for errors and rejections."""

    def __init__(self, bucket_seconds: float = 5.0, bucket_count: int = 12) -> None:
        if isinstance(bucket_seconds, bool) or not isinstance(bucket_seconds, (int, float)):
            raise ValueError("bucket_seconds must be a finite positive number")
        secs = float(bucket_seconds)
        if not math.isfinite(secs) or secs <= 0:
            raise ValueError("bucket_seconds must be a finite positive number")
        if isinstance(bucket_count, bool) or not isinstance(bucket_count, int) or bucket_count < 1:
            raise ValueError("bucket_count must be an integer >= 1")
        self._bucket_seconds = max(0.5, secs)
        self._bucket_count = bucket_count
        self._error_buckets: List[int] = [0] * self._bucket_count
        self._reject_buckets: List[int] = [0] * self._bucket_count
        self._bucket_ids: List[int] = [-1] * self._bucket_count

    @staticmethod
    def _coerce_now(now: Optional[float]) -> float:
        if now is None:
            return time.monotonic()
        if isinstance(now, bool) or not isinstance(now, (int, float)):
            raise ValueError("now must be a finite number")
        val = float(now)
        if not math.isfinite(val):
            raise ValueError("now must be finite")
        return val

    @property
    def window_seconds(self) -> float:
        return round(self._bucket_seconds * self._bucket_count, 3)

    def _slot(self, now: float) -> int:
        bucket_id = int(now // self._bucket_seconds)
        idx = bucket_id % self._bucket_count
        if self._bucket_ids[idx] != bucket_id:
            self._bucket_ids[idx] = bucket_id
            self._error_buckets[idx] = 0
            self._reject_buckets[idx] = 0
        return idx

    def record_error(self, now: Optional[float] = None) -> None:
        ts = self._coerce_now(now)
        self._error_buckets[self._slot(ts)] += 1

    def record_rejected(self, now: Optional[float] = None) -> None:
        ts = self._coerce_now(now)
        self._reject_buckets[self._slot(ts)] += 1

    def stats(self, now: Optional[float] = None) -> Dict[str, Any]:
        ts = self._coerce_now(now)
        current_id = int(ts // self._bucket_seconds)
        recent_errors = 0
        recent_rejected = 0
        for idx in range(self._bucket_count):
            bid = self._bucket_ids[idx]
            if bid >= 0 and (current_id - bid) < self._bucket_count:
                recent_errors += self._error_buckets[idx]
                recent_rejected += self._reject_buckets[idx]
        win = self.window_seconds
        return {
            "window_seconds": win,
            "recent_errors": recent_errors,
            "recent_rejected": recent_rejected,
            "errors_per_sec": round(recent_errors / win, 3),
            "rejections_per_sec": round(recent_rejected / win, 3),
        }


@dataclass
class BackendState:
    """Mutable runtime state and telemetry for a single upstream backend."""

    index: int
    config: BackendConfig
    circuit_breaker: CircuitBreaker
    healthy: bool = True
    active_connections: int = 0
    total_connections: int = 0
    bytes_in: int = 0
    bytes_out: int = 0
    total_failures: int = 0
    consecutive_health_failures: int = 0
    consecutive_health_successes: int = 0
    last_error: Optional[str] = None
    last_checked_at: Optional[float] = None
    last_checked_monotonic: Optional[float] = None
    last_success_monotonic: Optional[float] = None
    health_check_interval_seconds: Optional[float] = None
    connect_latencies_ms: Deque[float] = field(default_factory=lambda: deque(maxlen=256))

    def check_age_seconds(self, now: Optional[float] = None) -> Optional[float]:
        """Return monotonic age in seconds since the last probe or live connect."""
        latest: Optional[float] = self.last_checked_monotonic
        if self.last_success_monotonic is not None and (latest is None or self.last_success_monotonic > latest):
            latest = self.last_success_monotonic
        if latest is None:
            return None
        if now is None:
            ts = time.monotonic()
        else:
            if isinstance(now, bool) or not isinstance(now, (int, float)) or not math.isfinite(float(now)):
                raise ValueError("now must be a finite number")
            ts = float(now)
        return round(max(0.0, ts - latest), 3)

    def is_stale(self, max_stale_seconds: Optional[float] = None, now: Optional[float] = None) -> bool:
        """Return True if active health checks are enabled and freshness expired."""
        interval = self.health_check_interval_seconds
        threshold = max_stale_seconds
        if threshold is None:
            if interval is None:
                return False
            threshold = max(15.0, 3.0 * float(interval))
        elif isinstance(threshold, bool) or not isinstance(threshold, (int, float)) or not math.isfinite(float(threshold)) or float(threshold) < 0:
            raise ValueError("max_stale_seconds must be a finite non-negative number")
        age = self.check_age_seconds(now=now)
        if age is None:
            return interval is not None
        return age > float(threshold)

    def record_connect_latency(self, latency_ms: float) -> None:
        """Record upstream TCP connect duration in milliseconds (bounded ring buffer)."""
        if isinstance(latency_ms, bool):
            return
        val = float(latency_ms)
        if not math.isfinite(val):
            return
        self.connect_latencies_ms.append(round(max(0.0, val), 3))

    def connect_latency_summary(self) -> Dict[str, Optional[float]]:
        """Compute avg, p50, p95, and max connect latency in milliseconds."""
        ordered = sorted(float(x) for x in self.connect_latencies_ms if math.isfinite(float(x)))
        if not ordered:
            return {"avg_ms": None, "p50_ms": None, "p95_ms": None, "max_ms": None}
        n = len(ordered)

        def _pct(q: float) -> float:
            if n == 1:
                return ordered[0]
            pos = q * (n - 1)
            lo = int(pos)
            hi = min(lo + 1, n - 1)
            frac = pos - lo
            return ordered[lo] * (1.0 - frac) + ordered[hi] * frac

        return {
            "avg_ms": round(sum(ordered) / n, 3),
            "p50_ms": round(_pct(0.50), 3),
            "p95_ms": round(_pct(0.95), 3),
            "max_ms": round(ordered[-1], 3),
        }

    @property
    def host(self) -> str:
        return self.config.host

    @property
    def port(self) -> int:
        return self.config.port

    def display_label(self, redact_public_ips: bool = True) -> str:
        if self.config.name:
            return redact_text(self.config.name, redact=redact_public_ips)
        return f"{format_host(self.host, redact=redact_public_ips)}:{self.port}"

    def to_dict(self, redact_public_ips: bool = True) -> Dict[str, Any]:
        cb_state = self.circuit_breaker.state
        return {
            "index": self.index,
            "id": self.display_label(redact_public_ips=redact_public_ips),
            "host": format_host(self.host, redact=redact_public_ips),
            "port": self.port,
            "healthy": self.healthy,
            "circuit_state": cb_state.value,
            "active_connections": self.active_connections,
            "total_connections": self.total_connections,
            "bytes_in": self.bytes_in,
            "bytes_out": self.bytes_out,
            "consecutive_failures": self.circuit_breaker.consecutive_failures,
            "total_failures": self.total_failures,
            "last_error": redact_text(self.last_error, redact=redact_public_ips)
            if self.last_error is not None
            else None,
            "last_checked_at": self.last_checked_at,
            "check_age_seconds": self.check_age_seconds(),
            "stale": self.is_stale(),
            "connect_latency_ms": self.connect_latency_summary(),
        }


@dataclass
class MetricsCollector:
    """Aggregates global and per-backend proxy metrics."""

    strategy: str
    listen_host: str
    listen_port: int
    redact_public_ips: bool = True
    started_at: float = field(default_factory=time.monotonic)
    active_connections: int = 0
    total_connections: int = 0
    total_bytes_in: int = 0
    total_bytes_out: int = 0
    total_errors: int = 0
    total_rejected: int = 0
    rate_tracker: FixedWindowRateTracker = field(default_factory=FixedWindowRateTracker)
    backends: List[BackendState] = field(default_factory=list)

    def record_error(self) -> None:
        self.total_errors += 1
        self.rate_tracker.record_error()

    def record_rejected(self, count_as_error: bool = True) -> None:
        self.total_rejected += 1
        self.rate_tracker.record_rejected()
        if count_as_error:
            self.record_error()

    @classmethod
    def from_configs(
        cls,
        backends: List[BackendConfig],
        cb_config: CircuitBreakerConfig,
        strategy: str,
        listen_host: str,
        listen_port: int,
        redact_public_ips: bool = True,
        health_check_interval_seconds: Optional[float] = None,
    ) -> "MetricsCollector":
        states = [
            BackendState(
                index=idx,
                config=backend,
                circuit_breaker=CircuitBreaker(config=cb_config),
                health_check_interval_seconds=health_check_interval_seconds,
            )
            for idx, backend in enumerate(backends)
        ]
        return cls(
            strategy=strategy,
            listen_host=listen_host,
            listen_port=listen_port,
            redact_public_ips=redact_public_ips,
            backends=states,
        )

    def snapshot(self) -> Dict[str, Any]:
        backend_dicts = [b.to_dict(redact_public_ips=self.redact_public_ips) for b in self.backends]
        healthy_count = sum(
            1
            for b in self.backends
            if b.healthy and b.circuit_breaker.state is not CircuitState.OPEN
        )
        total_count = len(self.backends)
        if healthy_count == total_count and total_count > 0:
            overall_status = "healthy"
        elif healthy_count > 0:
            overall_status = "degraded"
        else:
            overall_status = "unhealthy"

        win_stats = self.rate_tracker.stats()
        emergency_mode = (
            overall_status != "healthy"
            or int(win_stats["recent_rejected"]) >= 10
            or int(win_stats["recent_errors"]) >= 10
        )

        return {
            "status": overall_status,
            "emergency_mode": emergency_mode,
            "uptime_seconds": round(max(0.0, time.monotonic() - self.started_at), 3),
            "strategy": self.strategy,
            "listen_host": format_host(self.listen_host, redact=self.redact_public_ips),
            "listen_port": self.listen_port,
            "active_connections": self.active_connections,
            "total_connections": self.total_connections,
            "total_bytes_in": self.total_bytes_in,
            "total_bytes_out": self.total_bytes_out,
            "total_errors": self.total_errors,
            "total_rejected": self.total_rejected,
            "recent_window": win_stats,
            "healthy_backends": healthy_count,
            "total_backends": total_count,
            "backends": backend_dicts,
        }

    def to_prometheus(self) -> str:
        """Render Prometheus v0.0.4 text exposition metrics with redacted hosts."""
        snap = self.snapshot()
        lines = [
            "# HELP rproxy_active_connections Current active proxied client connections.",
            "# TYPE rproxy_active_connections gauge",
            f"rproxy_active_connections {snap['active_connections']}",
            "# HELP rproxy_total_connections Total proxied client connections accepted.",
            "# TYPE rproxy_total_connections counter",
            f"rproxy_total_connections {snap['total_connections']}",
            "# HELP rproxy_total_errors Total upstream selection or relay errors.",
            "# TYPE rproxy_total_errors counter",
            f"rproxy_total_errors {snap['total_errors']}",
            "# HELP rproxy_rejected_connections Total client connections rejected by ACL or connection caps.",
            "# TYPE rproxy_rejected_connections counter",
            f"rproxy_rejected_connections {snap['total_rejected']}",
            "# HELP rproxy_healthy_backends Number of currently healthy backends.",
            "# TYPE rproxy_healthy_backends gauge",
            f"rproxy_healthy_backends {snap['healthy_backends']}",
            "# HELP rproxy_emergency_mode Whether proxy emergency mode is active (1=active, 0=normal).",
            "# TYPE rproxy_emergency_mode gauge",
            f"rproxy_emergency_mode {1 if snap['emergency_mode'] else 0}",
            "# HELP rproxy_recent_errors_60s Connection or upstream errors within the trailing 60s window.",
            "# TYPE rproxy_recent_errors_60s gauge",
            f"rproxy_recent_errors_60s {snap['recent_window']['recent_errors']}",
            "# HELP rproxy_recent_rejected_60s Connections rejected within the trailing 60s window.",
            "# TYPE rproxy_recent_rejected_60s gauge",
            f"rproxy_recent_rejected_60s {snap['recent_window']['recent_rejected']}",
            "# HELP rproxy_backend_healthy Upstream backend health state (1=healthy, 0=unhealthy).",
            "# TYPE rproxy_backend_healthy gauge",
            "# HELP rproxy_backend_circuit_open Upstream backend circuit breaker open state (1=OPEN, 0=CLOSED/HALF_OPEN).",
            "# TYPE rproxy_backend_circuit_open gauge",
            "# HELP rproxy_backend_stale Whether backend health telemetry exceeds stale threshold (1=stale, 0=fresh).",
            "# TYPE rproxy_backend_stale gauge",
            "# HELP rproxy_backend_check_age_seconds Seconds since last health check or live connection (-1 if unchecked).",
            "# TYPE rproxy_backend_check_age_seconds gauge",
            "# HELP rproxy_backend_bytes_in Total bytes sent to upstream backend.",
            "# TYPE rproxy_backend_bytes_in counter",
            "# HELP rproxy_backend_bytes_out Total bytes received from upstream backend.",
            "# TYPE rproxy_backend_bytes_out counter",
            "# HELP rproxy_backend_connect_p95_ms Upstream TCP connect latency p95 in milliseconds.",
            "# TYPE rproxy_backend_connect_p95_ms gauge",
        ]
        for b in snap["backends"]:
            lbl = (
                str(b["id"])
                .replace("\\", "\\\\")
                .replace('"', '\\"')
                .replace("\r", "")
                .replace("\n", "\\n")
            )
            tag = f'backend="{lbl}",index="{b["index"]}"'
            is_open = str(b.get("circuit_state", "")).upper() == CircuitState.OPEN.value
            healthy_val = 1 if (b["healthy"] and not is_open) else 0
            age_val = b.get("check_age_seconds")
            lines.append(f"rproxy_backend_healthy{{{tag}}} {healthy_val}")
            lines.append(f"rproxy_backend_circuit_open{{{tag}}} {1 if is_open else 0}")
            lines.append(f"rproxy_backend_stale{{{tag}}} {1 if b.get('stale') else 0}")
            lines.append(f"rproxy_backend_check_age_seconds{{{tag}}} {age_val if age_val is not None else -1}")
            lines.append(f"rproxy_backend_bytes_in{{{tag}}} {b['bytes_in']}")
            lines.append(f"rproxy_backend_bytes_out{{{tag}}} {b['bytes_out']}")
            p95 = (b.get("connect_latency_ms") or {}).get("p95_ms")
            lines.append(f"rproxy_backend_connect_p95_ms{{{tag}}} {p95 if p95 is not None else 0}")
        return "\n".join(lines) + "\n"
