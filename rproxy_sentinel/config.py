"""Configuration models and JSON loader for rproxy-sentinel."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

VALID_STRATEGIES = ("round_robin", "least_connections")
VALID_LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")


@dataclass
class BackendConfig:
    """Upstream TCP backend definition."""

    host: str
    port: int
    name: Optional[str] = None

    def __post_init__(self) -> None:
        if not isinstance(self.host, str) or not self.host.strip():
            raise ValueError("Backend host must be a non-empty string")
        self.host = self.host.strip()
        if not isinstance(self.port, int) or isinstance(self.port, bool) or not (1 <= self.port <= 65535):
            raise ValueError(f"Backend port must be an integer between 1 and 65535, got {self.port!r}")
        if self.name is not None:
            self.name = str(self.name).strip() or None

    @property
    def label(self) -> str:
        return self.name if self.name else f"{self.host}:{self.port}"


@dataclass
class CircuitBreakerConfig:
    """3-state Circuit Breaker thresholds and timings."""

    failure_threshold: int = 3
    recovery_timeout: float = 10.0
    half_open_max_calls: int = 1
    success_threshold: int = 1

    def __post_init__(self) -> None:
        if self.failure_threshold < 1:
            raise ValueError("circuit_breaker.failure_threshold must be >= 1")
        if self.recovery_timeout < 0:
            raise ValueError("circuit_breaker.recovery_timeout must be >= 0")
        if self.half_open_max_calls < 1:
            raise ValueError("circuit_breaker.half_open_max_calls must be >= 1")
        if self.success_threshold < 1:
            raise ValueError("circuit_breaker.success_threshold must be >= 1")


@dataclass
class HealthCheckConfig:
    """Active TCP health-check prober settings."""

    enabled: bool = True
    interval_seconds: float = 5.0
    timeout_seconds: float = 2.0
    unhealthy_threshold: int = 2
    healthy_threshold: int = 1

    def __post_init__(self) -> None:
        if self.interval_seconds <= 0:
            raise ValueError("health_check.interval_seconds must be > 0")
        if self.timeout_seconds <= 0:
            raise ValueError("health_check.timeout_seconds must be > 0")
        if self.unhealthy_threshold < 1:
            raise ValueError("health_check.unhealthy_threshold must be >= 1")
        if self.healthy_threshold < 1:
            raise ValueError("health_check.healthy_threshold must be >= 1")


@dataclass
class ProxyConfig:
    """Top-level configuration for rproxy-sentinel."""

    backends: List[BackendConfig]
    listen_host: str = "127.0.0.1"
    listen_port: int = 8080
    metrics_host: str = "127.0.0.1"
    metrics_port: Optional[int] = 9100
    strategy: str = "round_robin"
    connect_timeout: float = 3.0
    idle_timeout: float = 60.0
    shutdown_drain_timeout: float = 5.0
    buffer_size: int = 65536
    redact_public_ips: bool = True
    log_level: str = "INFO"
    circuit_breaker: CircuitBreakerConfig = field(default_factory=CircuitBreakerConfig)
    health_check: HealthCheckConfig = field(default_factory=HealthCheckConfig)

    def __post_init__(self) -> None:
        if not self.listen_host or not isinstance(self.listen_host, str):
            raise ValueError("listen_host must be a non-empty string")
        if not isinstance(self.listen_port, int) or isinstance(self.listen_port, bool) or not (0 <= self.listen_port <= 65535):
            raise ValueError(f"listen_port must be between 0 and 65535, got {self.listen_port!r}")
        if not self.metrics_host or not isinstance(self.metrics_host, str):
            raise ValueError("metrics_host must be a non-empty string")
        if self.metrics_port is not None:
            if (
                not isinstance(self.metrics_port, int)
                or isinstance(self.metrics_port, bool)
                or not (0 <= self.metrics_port <= 65535)
            ):
                raise ValueError(f"metrics_port must be None or between 0 and 65535, got {self.metrics_port!r}")
        if self.strategy not in VALID_STRATEGIES:
            raise ValueError(f"strategy must be one of {VALID_STRATEGIES}, got {self.strategy!r}")
        if self.connect_timeout <= 0:
            raise ValueError("connect_timeout must be > 0")
        if self.idle_timeout <= 0:
            raise ValueError("idle_timeout must be > 0")
        if self.shutdown_drain_timeout < 0:
            raise ValueError("shutdown_drain_timeout must be >= 0")
        if self.buffer_size < 1024:
            raise ValueError("buffer_size must be >= 1024")
        self.log_level = self.log_level.upper()
        if self.log_level not in VALID_LOG_LEVELS:
            raise ValueError(f"log_level must be one of {VALID_LOG_LEVELS}, got {self.log_level!r}")
        if not self.backends:
            raise ValueError("At least one backend must be configured")

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> "ProxyConfig":
        if not isinstance(raw, dict):
            raise ValueError("Configuration root must be a JSON object")

        raw_backends = raw.get("backends")
        if not isinstance(raw_backends, list) or not raw_backends:
            raise ValueError("'backends' must be a non-empty list")

        backends: List[BackendConfig] = []
        for idx, item in enumerate(raw_backends):
            if isinstance(item, str):
                backends.append(parse_backend_spec(item))
            elif isinstance(item, dict):
                if "host" not in item or "port" not in item:
                    raise ValueError(f"backends[{idx}] must contain 'host' and 'port'")
                backends.append(
                    BackendConfig(
                        host=str(item["host"]),
                        port=int(item["port"]),
                        name=item.get("name"),
                    )
                )
            else:
                raise ValueError(f"backends[{idx}] must be an object or 'host:port' string")

        cb_raw = raw.get("circuit_breaker") or {}
        if not isinstance(cb_raw, dict):
            raise ValueError("'circuit_breaker' must be an object")
        cb_cfg = CircuitBreakerConfig(
            failure_threshold=int(cb_raw.get("failure_threshold", 3)),
            recovery_timeout=float(cb_raw.get("recovery_timeout", 10.0)),
            half_open_max_calls=int(cb_raw.get("half_open_max_calls", 1)),
            success_threshold=int(cb_raw.get("success_threshold", 1)),
        )

        hc_raw = raw.get("health_check") or {}
        if not isinstance(hc_raw, dict):
            raise ValueError("'health_check' must be an object")
        hc_cfg = HealthCheckConfig(
            enabled=bool(hc_raw.get("enabled", True)),
            interval_seconds=float(hc_raw.get("interval_seconds", 5.0)),
            timeout_seconds=float(hc_raw.get("timeout_seconds", 2.0)),
            unhealthy_threshold=int(hc_raw.get("unhealthy_threshold", 2)),
            healthy_threshold=int(hc_raw.get("healthy_threshold", 1)),
        )

        metrics_port_raw = raw.get("metrics_port", 9100)
        metrics_port = None if metrics_port_raw is None else int(metrics_port_raw)

        return cls(
            backends=backends,
            listen_host=str(raw.get("listen_host", "127.0.0.1")),
            listen_port=int(raw.get("listen_port", 8080)),
            metrics_host=str(raw.get("metrics_host", "127.0.0.1")),
            metrics_port=metrics_port,
            strategy=str(raw.get("strategy", "round_robin")),
            connect_timeout=float(raw.get("connect_timeout", 3.0)),
            idle_timeout=float(raw.get("idle_timeout", 60.0)),
            shutdown_drain_timeout=float(raw.get("shutdown_drain_timeout", 5.0)),
            buffer_size=int(raw.get("buffer_size", 65536)),
            redact_public_ips=bool(raw.get("redact_public_ips", True)),
            log_level=str(raw.get("log_level", "INFO")),
            circuit_breaker=cb_cfg,
            health_check=hc_cfg,
        )


def parse_backend_spec(spec: str) -> BackendConfig:
    """Parse a 'host:port' or '[ipv6]:port' backend specification."""
    raw = spec.strip()
    if raw.startswith("["):
        end_bracket = raw.find("]")
        if end_bracket == -1 or end_bracket + 1 >= len(raw) or raw[end_bracket + 1] != ":":
            raise ValueError(f"Invalid IPv6 backend spec: {spec!r}")
        host = raw[1:end_bracket]
        port_str = raw[end_bracket + 2 :]
    else:
        if ":" not in raw:
            raise ValueError(f"Backend spec must be 'host:port', got {spec!r}")
        host, port_str = raw.rsplit(":", 1)

    try:
        port = int(port_str)
    except ValueError as exc:
        raise ValueError(f"Invalid port in backend spec {spec!r}") from exc

    return BackendConfig(host=host, port=port)


def load_config(path: Union[str, Path]) -> ProxyConfig:
    """Load and validate a ProxyConfig from a UTF-8 JSON file."""
    cfg_path = Path(path)
    text = cfg_path.read_text(encoding="utf-8")
    data = json.loads(text)
    return ProxyConfig.from_dict(data)
