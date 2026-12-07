"""CLI entrypoint for rproxy-sentinel."""

from __future__ import annotations

import argparse
import asyncio
from concurrent.futures import ThreadPoolExecutor
import ipaddress
import json
import logging
import math
import re
import select
import signal
import socket
import ssl
import sys
import time
import urllib.error
from urllib.parse import urlsplit
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

from .config import (
    BackendConfig,
    CircuitBreakerConfig,
    HealthCheckConfig,
    ProxyConfig,
    VALID_STRATEGIES,
    load_config,
    parse_backend_spec,
)
from .proxy import AsyncTCPReverseProxy
from .redaction import RedactingFormatter, format_host, redact_text


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="rproxy-sentinel",
        description="Zero-dependency asyncio TCP Reverse Proxy & Load Balancer.",
    )
    parser.add_argument(
        "-c",
        "--config",
        help="Path to JSON configuration file.",
    )
    parser.add_argument(
        "--listen-host",
        default=None,
        help="Proxy bind host (default: 127.0.0.1).",
    )
    parser.add_argument(
        "--listen-port",
        type=int,
        default=None,
        help="Proxy bind port (default: 8080).",
    )
    parser.add_argument(
        "--metrics-host",
        default=None,
        help="Telemetry HTTP bind host (default: 127.0.0.1).",
    )
    parser.add_argument(
        "--metrics-port",
        type=int,
        default=None,
        help="Telemetry HTTP bind port (default: 9100).",
    )
    parser.add_argument(
        "--no-metrics",
        action="store_true",
        help="Disable telemetry HTTP server.",
    )
    parser.add_argument(
        "-s",
        "--strategy",
        choices=VALID_STRATEGIES,
        default=None,
        help="Load balancing strategy (default: round_robin).",
    )
    parser.add_argument(
        "-b",
        "--backend",
        action="append",
        dest="backends",
        default=None,
        help="Upstream backend 'host:port' (repeatable).",
    )
    parser.add_argument(
        "--connect-timeout",
        type=float,
        default=None,
        help="Upstream TCP connect timeout in seconds (default: 3.0).",
    )
    parser.add_argument(
        "--idle-timeout",
        type=float,
        default=None,
        help="Connection idle timeout in seconds (default: 60.0).",
    )
    parser.add_argument(
        "--log-level",
        default=None,
        choices=["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"],
        help="Logging level (default: INFO).",
    )
    parser.add_argument(
        "--no-redact-ips",
        action="store_true",
        help="Disable [REDACTED-IP] redaction for non-loopback public IPs.",
    )
    parser.add_argument(
        "--disable-health-check",
        action="store_true",
        help="Disable background active health-check prober.",
    )
    parser.add_argument(
        "--status",
        action="store_true",
        help="Query running rproxy-sentinel telemetry endpoint and print JSON status.",
    )
    parser.add_argument(
        "--metrics-url",
        default="http://127.0.0.1:9100/metrics",
        help="Telemetry URL used by --status (default: http://127.0.0.1:9100/metrics).",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Validate configuration without starting the proxy server and print a redacted JSON summary.",
    )
    parser.add_argument(
        "--probe",
        action="store_true",
        help="Perform TCP connect pre-flight probes against all configured backends (implies --check).",
    )
    return parser


def build_config_from_args(args: argparse.Namespace) -> ProxyConfig:
    if args.config:
        cfg = load_config(args.config)
    else:
        if not args.backends:
            raise ValueError("Either --config or at least one --backend host:port is required")
        backends = [parse_backend_spec(spec) for spec in args.backends]
        cfg = ProxyConfig(
            backends=backends,
            circuit_breaker=CircuitBreakerConfig(),
            health_check=HealthCheckConfig(),
        )

    if args.backends and args.config:
        cfg.backends = [parse_backend_spec(spec) for spec in args.backends]
    if args.listen_host is not None:
        cfg.listen_host = args.listen_host
    if args.listen_port is not None:
        cfg.listen_port = args.listen_port
    if args.metrics_host is not None:
        cfg.metrics_host = args.metrics_host
    if args.no_metrics:
        cfg.metrics_port = None
    elif args.metrics_port is not None:
        cfg.metrics_port = args.metrics_port
    if args.strategy is not None:
        cfg.strategy = args.strategy
    if args.connect_timeout is not None:
        cfg.connect_timeout = args.connect_timeout
    if args.idle_timeout is not None:
        cfg.idle_timeout = args.idle_timeout
    if args.log_level is not None:
        cfg.log_level = args.log_level
    if args.no_redact_ips:
        cfg.redact_public_ips = False
    if args.disable_health_check:
        cfg.health_check.enabled = False

    # Re-validate after CLI overrides
    return ProxyConfig(
        backends=cfg.backends,
        listen_host=cfg.listen_host,
        listen_port=cfg.listen_port,
        metrics_host=cfg.metrics_host,
        metrics_port=cfg.metrics_port,
        strategy=cfg.strategy,
        connect_timeout=cfg.connect_timeout,
        idle_timeout=cfg.idle_timeout,
        shutdown_drain_timeout=cfg.shutdown_drain_timeout,
        buffer_size=cfg.buffer_size,
        max_connections=cfg.max_connections,
        max_connections_per_ip=cfg.max_connections_per_ip,
        allowed_client_cidrs=cfg.allowed_client_cidrs,
        redact_public_ips=cfg.redact_public_ips,
        log_level=cfg.log_level,
        circuit_breaker=cfg.circuit_breaker,
        health_check=cfg.health_check,
    )


def configure_logging(level: str, redact_public_ips: bool) -> None:
    root = logging.getLogger("rproxy_sentinel")
    root.setLevel(getattr(logging, level.upper(), logging.INFO))
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(
        RedactingFormatter(
            fmt="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
            redact=redact_public_ips,
        )
    )
    root.handlers.clear()
    root.addHandler(handler)
    root.propagate = False


_BLOCKED_METADATA_HOSTS = frozenset({
    "metadata.google.internal",
    "metadata.goog",
    "metadata",
    "instance-data",
})
_BLOCKED_TELEMETRY_V4_NETS = (
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.100.100.200/32"),
    ipaddress.ip_network("0.0.0.0/8"),
)
_BLOCKED_TELEMETRY_V6_NETS = (
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fd00:ec2::254/128"),
)


def _is_blocked_telemetry_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if an IP belongs to cloud metadata, link-local, multicast, or unspecified space."""
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    if ip_obj.is_loopback:
        return False
    if ip_obj.is_multicast or ip_obj.is_unspecified or ip_obj.is_link_local:
        return True
    if isinstance(ip_obj, ipaddress.IPv4Address):
        return any(ip_obj in net for net in _BLOCKED_TELEMETRY_V4_NETS)
    return any(ip_obj in net for net in _BLOCKED_TELEMETRY_V6_NETS)


_BLOCKED_TELEMETRY_SUFFIXES = (".internal", ".onion", ".localdomain", ".home.arpa", ".lan", ".arpa", ".invalid")


def _validate_metrics_url(url: str) -> str:
    """Validate telemetry URL against unsafe schemes, CRLF injection, userinfo, and metadata SSRF."""
    cleaned = (url or "").strip()
    if not cleaned:
        raise ValueError("Telemetry URL cannot be empty.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned) or re.search(r"%(?:0[da]|00)", cleaned, re.IGNORECASE):
        raise ValueError("Control characters are not allowed in telemetry URL.")

    try:
        parsed = urlsplit(cleaned)
    except ValueError as exc:
        raise ValueError("Malformed telemetry URL.") from exc
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError(f"Unsupported telemetry URL scheme: {parsed.scheme or 'none'}")
    if parsed.username or parsed.password:
        raise ValueError("Embedded credentials in telemetry URL are not allowed.")

    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        raise ValueError("Telemetry URL must include a valid host.")
    if host in _BLOCKED_METADATA_HOSTS or host.endswith(_BLOCKED_TELEMETRY_SUFFIXES):
        raise ValueError("Access to cloud metadata or reserved internal endpoints is blocked.")

    try:
        ip_literal = ipaddress.ip_address(host.split("%", 1)[0])
        if _is_blocked_telemetry_ip(ip_literal):
            raise ValueError("Blocked non-routable/metadata IP target for telemetry URL.")
        return cleaned
    except ValueError as exc:
        if "Blocked " in str(exc):
            raise

    if host != "localhost":
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except socket.gaierror:
            infos = []
        for info in infos:
            addr_str = str(info[4][0]).split("%", 1)[0]
            try:
                resolved = ipaddress.ip_address(addr_str)
            except ValueError:
                continue
            if _is_blocked_telemetry_ip(resolved):
                raise ValueError("Resolved telemetry host points to a blocked metadata/link-local address.")

    return cleaned


class _SafeMetricsRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Validate HTTP redirect destinations before following to prevent metadata/scheme SSRF."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        _validate_metrics_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def fetch_status(url: str, timeout: float = 3.0, redact_public_ips: bool = True) -> str:
    safe_url = _validate_metrics_url(url)
    try:
        safe_timeout = float(timeout)
    except (TypeError, ValueError):
        safe_timeout = 3.0
    if not math.isfinite(safe_timeout):
        safe_timeout = 3.0
    safe_timeout = max(0.2, min(safe_timeout, 30.0))
    req = urllib.request.Request(safe_url, method="GET")
    opener = urllib.request.build_opener(
        _SafeMetricsRedirectHandler,
        urllib.request.HTTPSHandler(context=ssl.create_default_context()),
    )
    with opener.open(req, timeout=safe_timeout) as resp:
        raw = resp.read(1_048_577)[:1_048_576].decode("utf-8", errors="replace")
    try:
        parsed = json.loads(raw)
        rendered = json.dumps(parsed, indent=2)
    except json.JSONDecodeError:
        rendered = raw.rstrip("\n")
    return redact_text(rendered, redact=redact_public_ips)


def _is_port_available(host: str, port: int) -> bool:
    """Check whether TCP host:port can be bound locally right now without leaving a socket open."""
    if port <= 0:
        return True
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            sock.bind((host, port))
        return True
    except OSError:
        return False


def _probe_backend_tcp(backend: BackendConfig, timeout: float, redact_public_ips: bool) -> Dict[str, Any]:
    """Probe an upstream backend via TCP connect and passively sniff any greeting banner."""
    safe_host = format_host(backend.host, redact=redact_public_ips)
    safe_label = redact_text(backend.label, redact=redact_public_ips)
    started = time.perf_counter()
    banner = ""
    try:
        with socket.create_connection((backend.host, backend.port), timeout=timeout) as sock:
            latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
            ready, _, _ = select.select([sock], [], [], min(0.15, timeout))
            if ready:
                try:
                    raw_banner = sock.recv(256)
                    banner = redact_text(
                        raw_banner.decode("utf-8", errors="replace").strip(),
                        redact=redact_public_ips,
                    )[:120]
                except OSError:
                    banner = ""
        return {
            "label": safe_label,
            "host": safe_host,
            "port": backend.port,
            "reachable": True,
            "latency_ms": latency_ms,
            "banner": banner,
        }
    except OSError as exc:
        latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
        return {
            "label": safe_label,
            "host": safe_host,
            "port": backend.port,
            "reachable": False,
            "latency_ms": latency_ms,
            "error": redact_text(str(exc), redact=redact_public_ips),
        }


def run_preflight_check(config: ProxyConfig, probe: bool = False) -> Tuple[Dict[str, Any], bool]:
    """Validate ProxyConfig and optionally TCP-probe all backends concurrently, returning (report, ok)."""
    redact = config.redact_public_ips
    backend_reports: List[Dict[str, Any]] = []
    all_reachable = True

    if probe:
        worker_count = max(1, min(len(config.backends), 16))
        with ThreadPoolExecutor(max_workers=worker_count) as pool:
            backend_reports = list(
                pool.map(
                    lambda b: _probe_backend_tcp(b, timeout=config.connect_timeout, redact_public_ips=redact),
                    config.backends,
                )
            )
        all_reachable = all(bool(entry.get("reachable")) for entry in backend_reports)
    else:
        for backend in config.backends:
            backend_reports.append(
                {
                    "label": redact_text(backend.label, redact=redact),
                    "host": format_host(backend.host, redact=redact),
                    "port": backend.port,
                }
            )

    report: Dict[str, Any] = {
        "valid": True,
        "listen": f"{format_host(config.listen_host, redact=redact)}:{config.listen_port}",
        "metrics": (
            f"{format_host(config.metrics_host, redact=redact)}:{config.metrics_port}"
            if config.metrics_port is not None
            else None
        ),
        "strategy": config.strategy,
        "redact_public_ips": redact,
        "probed": probe,
        "all_backends_reachable": all_reachable if probe else None,
        "listen_port_available": _is_port_available(config.listen_host, config.listen_port) if probe else None,
        "metrics_port_available": (
            _is_port_available(config.metrics_host, config.metrics_port)
            if (probe and config.metrics_port is not None)
            else None
        ),
        "backends": backend_reports,
    }
    return report, (all_reachable if probe else True)


async def _run_proxy_until_stopped(config: ProxyConfig) -> None:
    proxy = AsyncTCPReverseProxy(config)
    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()

    def _trigger_stop() -> None:
        stop_event.set()

    loop_signals: List[int] = []
    previous_handlers: List[Tuple[int, Any]] = []

    for sig_name in ("SIGINT", "SIGTERM", "SIGBREAK"):
        sig = getattr(signal, sig_name, None)
        if sig is None:
            continue
        try:
            loop.add_signal_handler(sig, _trigger_stop)
            loop_signals.append(sig)
        except NotImplementedError:
            # Windows ProactorEventLoop does not support add_signal_handler
            try:
                prev = signal.getsignal(sig)
                signal.signal(sig, lambda _s, _f: loop.call_soon_threadsafe(_trigger_stop))
                previous_handlers.append((sig, prev))
            except ValueError:
                pass
        except ValueError:
            pass

    try:
        await proxy.start()
        await stop_event.wait()
    finally:
        for sig in loop_signals:
            try:
                loop.remove_signal_handler(sig)
            except Exception:
                pass
        for sig, prev in previous_handlers:
            try:
                signal.signal(sig, prev)
            except (ValueError, OSError):
                pass
        await proxy.stop()


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    redact = not args.no_redact_ips

    if args.status:
        try:
            output = fetch_status(
                args.metrics_url,
                redact_public_ips=redact,
            )
            print(output)
            return 0
        except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
            safe_url = redact_text(args.metrics_url, redact=redact)
            err = redact_text(str(exc), redact=redact)
            print(f"Failed to query status from {safe_url}: {err}", file=sys.stderr)
            return 1

    try:
        config = build_config_from_args(args)
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        err = redact_text(str(exc), redact=redact)
        print(f"Configuration error: {err}", file=sys.stderr)
        return 2

    if args.check or args.probe:
        report, ok = run_preflight_check(config, probe=args.probe)
        print(redact_text(json.dumps(report, indent=2, ensure_ascii=False), redact=config.redact_public_ips))
        return 0 if ok else 1

    configure_logging(config.log_level, config.redact_public_ips)

    try:
        asyncio.run(_run_proxy_until_stopped(config))
    except KeyboardInterrupt:
        pass
    except OSError as exc:
        err = redact_text(str(exc), redact=config.redact_public_ips)
        print(f"Proxy startup error: {err}", file=sys.stderr)
        return 1
    return 0
