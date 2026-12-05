"""Runtime backend state and live telemetry metrics collection."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .circuit_breaker import CircuitBreaker, CircuitState
from .config import BackendConfig, CircuitBreakerConfig
from .redaction import format_host, redact_text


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
    backends: List[BackendState] = field(default_factory=list)

    @classmethod
    def from_configs(
        cls,
        backends: List[BackendConfig],
        cb_config: CircuitBreakerConfig,
        strategy: str,
        listen_host: str,
        listen_port: int,
        redact_public_ips: bool = True,
    ) -> "MetricsCollector":
        states = [
            BackendState(
                index=idx,
                config=backend,
                circuit_breaker=CircuitBreaker(config=cb_config),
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

        return {
            "status": overall_status,
            "uptime_seconds": round(max(0.0, time.monotonic() - self.started_at), 3),
            "strategy": self.strategy,
            "listen_host": format_host(self.listen_host, redact=self.redact_public_ips),
            "listen_port": self.listen_port,
            "active_connections": self.active_connections,
            "total_connections": self.total_connections,
            "total_bytes_in": self.total_bytes_in,
            "total_bytes_out": self.total_bytes_out,
            "total_errors": self.total_errors,
            "healthy_backends": healthy_count,
            "total_backends": total_count,
            "backends": backend_dicts,
        }
