"""CLI entrypoint for rproxy-sentinel."""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import signal
import sys
import urllib.error
import urllib.request
from typing import Any, List, Optional, Tuple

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
from .redaction import RedactingFormatter, redact_text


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


def fetch_status(url: str, timeout: float = 3.0, redact_public_ips: bool = True) -> str:
    req = urllib.request.Request(url, method="GET")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8")
    parsed = json.loads(raw)
    rendered = json.dumps(parsed, indent=2)
    return redact_text(rendered, redact=redact_public_ips)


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
