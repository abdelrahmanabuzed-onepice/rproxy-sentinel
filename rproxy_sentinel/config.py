"""Configuration models and JSON loader for rproxy-sentinel."""

from __future__ import annotations

import ipaddress
import json
import math
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

VALID_STRATEGIES = ("round_robin", "least_connections")
VALID_LOG_LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")


def _require_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{field_name} must be an integer, got {value!r}")
    return value


def _require_float(value: Any, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{field_name} must be a number, got {value!r}")
    result = float(value)
    if not math.isfinite(result):
        raise ValueError(f"{field_name} must be finite, got {value!r}")
    return result


def _require_bool(value: Any, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{field_name} must be a boolean, got {value!r}")
    return value


def _require_str(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string, got {value!r}")
    return value


def _validate_bind_host(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError(f"{field_name} contains invalid control characters")
    clean = value.strip()
    if "://" in clean or any(ch in clean for ch in ("@", "/", "\\", "?", "#")) or any(ch.isspace() for ch in clean):
        raise ValueError(f"{field_name} contains invalid delimiters or internal whitespace")
    return clean


@dataclass
class BackendConfig:
    """Upstream TCP backend definition."""

    host: str
    port: int
    name: Optional[str] = None

    def __post_init__(self) -> None:
        if not isinstance(self.host, str) or not self.host.strip():
            raise ValueError("Backend host must be a non-empty string")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in self.host):
            raise ValueError("Backend host contains invalid URL scheme, userinfo, or control characters")
        self.host = self.host.strip()
        if (
            "://" in self.host
            or "@" in self.host
            or any(ch in self.host for ch in ("/", "\\", "?", "#", ";"))
            or any(ch.isspace() for ch in self.host)
        ):
            raise ValueError("Backend host contains invalid URL scheme, userinfo, delimiters, whitespace, or control characters")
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
        if isinstance(self.failure_threshold, bool) or self.failure_threshold < 1:
            raise ValueError("circuit_breaker.failure_threshold must be an integer >= 1")
        if not math.isfinite(self.recovery_timeout) or self.recovery_timeout < 0:
            raise ValueError("circuit_breaker.recovery_timeout must be finite and >= 0")
        if isinstance(self.half_open_max_calls, bool) or self.half_open_max_calls < 1:
            raise ValueError("circuit_breaker.half_open_max_calls must be an integer >= 1")
        if isinstance(self.success_threshold, bool) or self.success_threshold < 1:
            raise ValueError("circuit_breaker.success_threshold must be an integer >= 1")


@dataclass
class HealthCheckConfig:
    """Active TCP health-check prober settings."""

    enabled: bool = True
    interval_seconds: float = 5.0
    timeout_seconds: float = 2.0
    unhealthy_threshold: int = 2
    healthy_threshold: int = 1

    def __post_init__(self) -> None:
        if not isinstance(self.enabled, bool):
            raise ValueError("health_check.enabled must be a boolean")
        if not math.isfinite(self.interval_seconds) or self.interval_seconds <= 0:
            raise ValueError("health_check.interval_seconds must be finite and > 0")
        if not math.isfinite(self.timeout_seconds) or self.timeout_seconds <= 0:
            raise ValueError("health_check.timeout_seconds must be finite and > 0")
        if isinstance(self.unhealthy_threshold, bool) or self.unhealthy_threshold < 1:
            raise ValueError("health_check.unhealthy_threshold must be an integer >= 1")
        if isinstance(self.healthy_threshold, bool) or self.healthy_threshold < 1:
            raise ValueError("health_check.healthy_threshold must be an integer >= 1")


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
    max_connections: int = 0
    max_connections_per_ip: int = 0
    allowed_client_cidrs: Tuple[str, ...] = ()
    redact_public_ips: bool = True
    log_level: str = "INFO"
    circuit_breaker: CircuitBreakerConfig = field(default_factory=CircuitBreakerConfig)
    health_check: HealthCheckConfig = field(default_factory=HealthCheckConfig)

    def __post_init__(self) -> None:
        self.listen_host = _validate_bind_host(self.listen_host, "listen_host")
        if not isinstance(self.listen_port, int) or isinstance(self.listen_port, bool) or not (0 <= self.listen_port <= 65535):
            raise ValueError(f"listen_port must be between 0 and 65535, got {self.listen_port!r}")
        self.metrics_host = _validate_bind_host(self.metrics_host, "metrics_host")
        if self.metrics_port is not None:
            if (
                not isinstance(self.metrics_port, int)
                or isinstance(self.metrics_port, bool)
                or not (0 <= self.metrics_port <= 65535)
            ):
                raise ValueError(f"metrics_port must be None or between 0 and 65535, got {self.metrics_port!r}")
        if self.strategy not in VALID_STRATEGIES:
            raise ValueError(f"strategy must be one of {VALID_STRATEGIES}, got {self.strategy!r}")
        if isinstance(self.connect_timeout, bool) or not math.isfinite(self.connect_timeout) or self.connect_timeout <= 0:
            raise ValueError("connect_timeout must be finite and > 0")
        if isinstance(self.idle_timeout, bool) or not math.isfinite(self.idle_timeout) or self.idle_timeout <= 0:
            raise ValueError("idle_timeout must be finite and > 0")
        if isinstance(self.shutdown_drain_timeout, bool) or not math.isfinite(self.shutdown_drain_timeout) or self.shutdown_drain_timeout < 0:
            raise ValueError("shutdown_drain_timeout must be finite and >= 0")
        if isinstance(self.buffer_size, bool) or self.buffer_size < 1024:
            raise ValueError("buffer_size must be an integer >= 1024")
        if isinstance(self.max_connections, bool) or not isinstance(self.max_connections, int) or self.max_connections < 0:
            raise ValueError(f"max_connections must be >= 0 (0 = unlimited), got {self.max_connections!r}")
        if (
            isinstance(self.max_connections_per_ip, bool)
            or not isinstance(self.max_connections_per_ip, int)
            or self.max_connections_per_ip < 0
        ):
            raise ValueError(
                f"max_connections_per_ip must be >= 0 (0 = unlimited), got {self.max_connections_per_ip!r}"
            )
        normalized_cidrs: List[str] = []
        for raw_cidr in self.allowed_client_cidrs:
            if not isinstance(raw_cidr, str) or not raw_cidr.strip():
                raise ValueError(f"allowed_client_cidrs entries must be non-empty strings, got {raw_cidr!r}")
            try:
                net = ipaddress.ip_network(raw_cidr.strip(), strict=False)
            except ValueError as exc:
                raise ValueError(f"Invalid CIDR in allowed_client_cidrs: {raw_cidr!r}") from exc
            normalized_cidrs.append(str(net))
        self.allowed_client_cidrs = tuple(normalized_cidrs)
        if not isinstance(self.redact_public_ips, bool):
            raise ValueError("redact_public_ips must be a boolean")
        if not isinstance(self.log_level, str):
            raise ValueError("log_level must be a string")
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
                        host=_require_str(item.get("host"), f"backends[{idx}].host"),
                        port=_require_int(item.get("port"), f"backends[{idx}].port"),
                        name=item.get("name"),
                    )
                )
            else:
                raise ValueError(f"backends[{idx}] must be an object or 'host:port' string")

        cb_raw = raw.get("circuit_breaker")
        if cb_raw is None:
            cb_raw = {}
        if not isinstance(cb_raw, dict):
            raise ValueError("'circuit_breaker' must be an object")
        cb_cfg = CircuitBreakerConfig(
            failure_threshold=_require_int(cb_raw.get("failure_threshold", 3), "circuit_breaker.failure_threshold"),
            recovery_timeout=_require_float(cb_raw.get("recovery_timeout", 10.0), "circuit_breaker.recovery_timeout"),
            half_open_max_calls=_require_int(cb_raw.get("half_open_max_calls", 1), "circuit_breaker.half_open_max_calls"),
            success_threshold=_require_int(cb_raw.get("success_threshold", 1), "circuit_breaker.success_threshold"),
        )

        hc_raw = raw.get("health_check")
        if hc_raw is None:
            hc_raw = {}
        if not isinstance(hc_raw, dict):
            raise ValueError("'health_check' must be an object")
        hc_cfg = HealthCheckConfig(
            enabled=_require_bool(hc_raw.get("enabled", True), "health_check.enabled"),
            interval_seconds=_require_float(hc_raw.get("interval_seconds", 5.0), "health_check.interval_seconds"),
            timeout_seconds=_require_float(hc_raw.get("timeout_seconds", 2.0), "health_check.timeout_seconds"),
            unhealthy_threshold=_require_int(hc_raw.get("unhealthy_threshold", 2), "health_check.unhealthy_threshold"),
            healthy_threshold=_require_int(hc_raw.get("healthy_threshold", 1), "health_check.healthy_threshold"),
        )

        metrics_port_raw = raw.get("metrics_port", 9100)
        metrics_port = None if metrics_port_raw is None else _require_int(metrics_port_raw, "metrics_port")

        cidrs_raw = raw.get("allowed_client_cidrs", ())
        if cidrs_raw is None:
            cidrs_tuple: Tuple[str, ...] = ()
        elif isinstance(cidrs_raw, (list, tuple)):
            cidrs_tuple = tuple(
                _require_str(entry, f"allowed_client_cidrs[{idx}]")
                for idx, entry in enumerate(cidrs_raw)
            )
        else:
            raise ValueError("'allowed_client_cidrs' must be a list of CIDR strings")

        return cls(
            backends=backends,
            listen_host=_require_str(raw.get("listen_host", "127.0.0.1"), "listen_host"),
            listen_port=_require_int(raw.get("listen_port", 8080), "listen_port"),
            metrics_host=_require_str(raw.get("metrics_host", "127.0.0.1"), "metrics_host"),
            metrics_port=metrics_port,
            strategy=_require_str(raw.get("strategy", "round_robin"), "strategy"),
            connect_timeout=_require_float(raw.get("connect_timeout", 3.0), "connect_timeout"),
            idle_timeout=_require_float(raw.get("idle_timeout", 60.0), "idle_timeout"),
            shutdown_drain_timeout=_require_float(raw.get("shutdown_drain_timeout", 5.0), "shutdown_drain_timeout"),
            buffer_size=_require_int(raw.get("buffer_size", 65536), "buffer_size"),
            max_connections=_require_int(raw.get("max_connections", 0), "max_connections"),
            max_connections_per_ip=_require_int(raw.get("max_connections_per_ip", 0), "max_connections_per_ip"),
            allowed_client_cidrs=cidrs_tuple,
            redact_public_ips=_require_bool(raw.get("redact_public_ips", True), "redact_public_ips"),
            log_level=_require_str(raw.get("log_level", "INFO"), "log_level"),
            circuit_breaker=cb_cfg,
            health_check=hc_cfg,
        )


def parse_backend_spec(spec: str) -> BackendConfig:
    """Parse a 'host:port' or '[ipv6]:port' backend specification."""
    if not isinstance(spec, str) or any(ord(ch) < 32 or ord(ch) == 127 for ch in spec):
        raise ValueError("Backend spec contains invalid control characters")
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


_MAX_CONFIG_BYTES = 10 * 1024 * 1024


def load_config(path: Union[str, Path]) -> ProxyConfig:
    """Load and validate a ProxyConfig from a UTF-8 (or UTF-8 BOM) JSON file."""
    from .redaction import read_safe_text_file

    text = read_safe_text_file(
        path,
        max_bytes=_MAX_CONFIG_BYTES,
        encoding="utf-8-sig",
        label="config path",
    )
    data = json.loads(text)
    return ProxyConfig.from_dict(data)
