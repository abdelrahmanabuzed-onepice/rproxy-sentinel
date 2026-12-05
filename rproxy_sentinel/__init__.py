"""rproxy-sentinel: Zero-dependency asyncio TCP Reverse Proxy & Load Balancer."""

from .balancer import LoadBalancer
from .circuit_breaker import CircuitBreaker, CircuitState
from .config import (
    BackendConfig,
    CircuitBreakerConfig,
    HealthCheckConfig,
    ProxyConfig,
    load_config,
    parse_backend_spec,
)
from .health import HealthChecker
from .metrics import BackendState, MetricsCollector
from .proxy import AsyncTCPReverseProxy
from .redaction import REDACTED_IP, format_host, is_public_ip, redact_text
from .telemetry import TelemetryServer

__version__ = "0.1.0"

__all__ = [
    "AsyncTCPReverseProxy",
    "BackendConfig",
    "BackendState",
    "CircuitBreaker",
    "CircuitBreakerConfig",
    "CircuitState",
    "HealthCheckConfig",
    "HealthChecker",
    "LoadBalancer",
    "MetricsCollector",
    "ProxyConfig",
    "REDACTED_IP",
    "TelemetryServer",
    "__version__",
    "format_host",
    "is_public_ip",
    "load_config",
    "parse_backend_spec",
    "redact_text",
]
