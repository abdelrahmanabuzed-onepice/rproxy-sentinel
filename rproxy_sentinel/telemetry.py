"""Lightweight asyncio HTTP server for /health, /metrics, and /status JSON telemetry."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import os
from pathlib import Path
from typing import Any, Dict, Optional, Set
from urllib.parse import urlsplit

from .metrics import MetricsCollector
from .redaction import (
    format_host,
    has_control_chars,
    has_symlink_or_reparse_ancestor,
    is_symlink_or_reparse,
    read_safe_text_file,
    redact_text,
)

logger = logging.getLogger("rproxy_sentinel.telemetry")

_DASHBOARD_CSP = (
    "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
    "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"
)
_DASHBOARD_PATH = Path(__file__).with_name("templates") / "dashboard.html"
_MAX_DASHBOARD_BYTES = 2 * 1024 * 1024


def _load_dashboard_html() -> str:
    try:
        return read_safe_text_file(
            _DASHBOARD_PATH,
            max_bytes=_MAX_DASHBOARD_BYTES,
            encoding="utf-8-sig",
            label="dashboard HTML",
            symlink_check=is_symlink_or_reparse,
            ancestor_check=has_symlink_or_reparse_ancestor,
        )
    except (OSError, ValueError) as exc:
        logger.debug("Fallback dashboard HTML used after read failure: %s", redact_text(str(exc), redact=True))
    return "<!DOCTYPE html><html><body><h1>RProxy Sentinel Telemetry HUD</h1><p>Use /metrics for JSON.</p></body></html>"


_HTTP_STATUS_REASONS = {
    200: "OK",
    204: "No Content",
    400: "Bad Request",
    403: "Forbidden",
    404: "Not Found",
    405: "Method Not Allowed",
    500: "Internal Server Error",
    503: "Service Unavailable",
}


class TelemetryServer:
    """Pure-stdlib asyncio HTTP server exposing live proxy telemetry."""

    def __init__(
        self,
        metrics: MetricsCollector,
        host: str = "127.0.0.1",
        port: int = 9100,
    ) -> None:
        if not isinstance(host, str) or not host.strip():
            raise ValueError("Telemetry host must be a non-empty string")
        if has_control_chars(host) or any(ch in host.strip() for ch in ("/", "\\", "?", "#", "@")) or any(ch.isspace() for ch in host.strip()):
            raise ValueError("Telemetry host contains invalid delimiters or control characters")
        if isinstance(port, bool) or not isinstance(port, int) or not (0 <= port <= 65535):
            raise ValueError(f"Telemetry port must be an integer between 0 and 65535, got {port!r}")
        self._metrics = metrics
        self._host = host.strip()
        self._port = port
        self._server: Optional[asyncio.AbstractServer] = None
        self._tasks: Set[asyncio.Task[None]] = set()

    @staticmethod
    def _is_loopback_bind(host: str) -> bool:
        clean = host.strip().strip("[]").split("%", 1)[0].lower().rstrip(".")
        if clean == "localhost":
            return True
        try:
            return ipaddress.ip_address(clean).is_loopback
        except ValueError:
            return False

    def _is_trusted_host_header(self, header_text: str) -> bool:
        """Reject cross-origin / DNS-rebinding Host headers when bound to a loopback interface."""
        if not self._is_loopback_bind(self._host):
            return True
        host_values = []
        for line in header_text.split("\r\n")[1:]:
            if not line:
                break
            name, sep, val = line.partition(":")
            if sep and name.strip().lower() == "host":
                host_values.append(val.strip())
        if len(host_values) > 1:
            return False
        if not host_values:
            return True
        raw_host = host_values[0]
        if not raw_host or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in raw_host):
            return False
        try:
            parsed = urlsplit(f"http://{raw_host}")
        except ValueError:
            return False
        if parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment:
            return False
        req_host = (parsed.hostname or "").strip().lower().rstrip(".")
        if not req_host:
            return False
        if req_host == "localhost":
            return True
        try:
            return ipaddress.ip_address(req_host.split("%", 1)[0]).is_loopback
        except ValueError:
            return False

    @property
    def port(self) -> int:
        if self._server and self._server.sockets:
            return int(self._server.sockets[0].getsockname()[1])
        return self._port

    async def start(self) -> None:
        if self._server is not None:
            return
        self._server = await asyncio.start_server(
            self._handle_http_client,
            self._host,
            self._port,
        )
        host_label = format_host(self._host, redact=self._metrics.redact_public_ips)
        if ":" in host_label and not host_label.startswith("["):
            host_label = f"[{host_label}]"
        logger.info("Telemetry HTTP server listening on http://%s:%d", host_label, self.port)

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()

        if self._tasks:
            for task in list(self._tasks):
                task.cancel()
            await asyncio.gather(*list(self._tasks), return_exceptions=True)
            self._tasks.clear()

        if self._server is not None:
            await self._server.wait_closed()
            self._server = None

        await asyncio.sleep(0)

    def _handle_http_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        if len(self._tasks) >= 64:
            self._metrics.record_rejected(count_as_error=False)
            logger.warning("Telemetry connection rejected: max concurrent HTTP clients reached (64)")
            writer.close()
            return
        task = asyncio.create_task(self._serve_connection(reader, writer), name="rproxy-telemetry-conn")
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _serve_connection(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            raw_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5.0)
        except asyncio.IncompleteReadError:
            await self._close_writer(writer)
            return
        except asyncio.LimitOverrunError:
            await self._send_json(writer, 400, {"error": "Request header too large"})
            await self._close_writer(writer)
            return
        except (asyncio.TimeoutError, OSError):
            await self._close_writer(writer)
            return
        except asyncio.CancelledError:
            await self._close_writer(writer)
            raise

        try:
            header_text = raw_head.decode("latin-1")
            request_line = header_text.split("\r\n", 1)[0]
            parts = request_line.split()
            if len(parts) < 2 or not parts[1]:
                await self._send_json(writer, 400, {"error": "Malformed HTTP request line"})
                return

            method = parts[0].upper()
            target = parts[1]
            if any(ord(ch) < 32 or ord(ch) == 127 for ch in target) or not target.startswith("/"):
                await self._send_json(writer, 400, {"error": "Malformed request target"})
                return
            try:
                parsed_target = urlsplit(target)
                if parsed_target.scheme or parsed_target.netloc:
                    await self._send_json(writer, 400, {"error": "Malformed request target"})
                    return
                path = parsed_target.path
            except ValueError:
                await self._send_json(writer, 400, {"error": "Malformed request target"})
                return

            if not self._is_trusted_host_header(header_text):
                await self._send_json(writer, 403, {"error": "Untrusted Host header"})
                return

            if method not in ("GET", "HEAD"):
                await self._send_json(
                    writer,
                    405,
                    {"error": "Method not allowed"},
                    head_only=(method == "HEAD"),
                    allow="GET, HEAD",
                )
                return

            head_only = method == "HEAD"
            if path == "/health":
                snap = self._metrics.snapshot()
                payload: Dict[str, Any] = {
                    "status": snap["status"],
                    "emergency_mode": snap["emergency_mode"],
                    "healthy_backends": snap["healthy_backends"],
                    "total_backends": snap["total_backends"],
                    "active_connections": snap["active_connections"],
                    "uptime_seconds": snap["uptime_seconds"],
                }
                await self._send_json(writer, 200, payload, head_only=head_only)
            elif path == "/readyz":
                snap = self._metrics.snapshot()
                is_ready = int(snap["healthy_backends"]) > 0
                payload = {
                    "ready": is_ready,
                    "status": snap["status"],
                    "healthy_backends": snap["healthy_backends"],
                    "total_backends": snap["total_backends"],
                }
                await self._send_json(
                    writer,
                    200 if is_ready else 503,
                    payload,
                    head_only=head_only,
                )
            elif path in ("/prometheus", "/metrics/prom"):
                prom_text = self._metrics.to_prometheus()
                await self._send_text(
                    writer,
                    200,
                    prom_text,
                    content_type="text/plain; version=0.0.4; charset=utf-8",
                    head_only=head_only,
                )
            elif path in ("/metrics", "/status", "/"):
                snap = self._metrics.snapshot()
                await self._send_json(writer, 200, snap, head_only=head_only)
            elif path in ("/dashboard", "/ui"):
                await self._send_text(
                    writer,
                    200,
                    _load_dashboard_html(),
                    content_type="text/html; charset=utf-8",
                    head_only=head_only,
                    csp=_DASHBOARD_CSP,
                )
            elif path == "/favicon.ico":
                await self._send_text(
                    writer,
                    204,
                    "",
                    content_type="image/x-icon",
                    head_only=True,
                )
            else:
                safe_path = redact_text(path, redact=self._metrics.redact_public_ips)
                await self._send_json(
                    writer,
                    404,
                    {"error": "Not found", "path": safe_path},
                    head_only=head_only,
                )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.exception(
                "Telemetry handler error: %s",
                redact_text(str(exc) or exc.__class__.__name__, redact=self._metrics.redact_public_ips),
            )
            try:
                await self._send_json(writer, 500, {"error": "Internal server error"})
            except Exception as send_exc:
                logger.debug(
                    "Telemetry 500 response send skipped: %s",
                    redact_text(str(send_exc), redact=self._metrics.redact_public_ips),
                )
        finally:
            await self._close_writer(writer)

    async def _send_json(
        self,
        writer: asyncio.StreamWriter,
        status_code: int,
        payload: Dict[str, Any],
        head_only: bool = False,
        allow: Optional[str] = None,
    ) -> None:
        await self._send_text(
            writer,
            status_code,
            json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
            content_type="application/json; charset=utf-8",
            head_only=head_only,
            allow=allow,
        )

    async def _send_text(
        self,
        writer: asyncio.StreamWriter,
        status_code: int,
        text: str,
        *,
        content_type: str,
        head_only: bool = False,
        csp: str = "default-src 'none'; frame-ancestors 'none'",
        allow: Optional[str] = None,
    ) -> None:
        body = b"" if status_code == 204 else text.encode("utf-8")
        reason = _HTTP_STATUS_REASONS.get(status_code, "OK")
        content_length_line = f"Content-Length: {len(body)}\r\n" if status_code != 204 else ""
        allow_line = f"Allow: {allow}\r\n" if (allow and not has_control_chars(allow)) else ""
        headers = (
            f"HTTP/1.1 {status_code} {reason}\r\n"
            f"Content-Type: {content_type}\r\n"
            f"{content_length_line}"
            f"{allow_line}"
            f"Cache-Control: no-store\r\n"
            f"Content-Security-Policy: {csp}\r\n"
            f"Cross-Origin-Opener-Policy: same-origin\r\n"
            f"Cross-Origin-Resource-Policy: same-origin\r\n"
            f"X-Content-Type-Options: nosniff\r\n"
            f"X-Frame-Options: DENY\r\n"
            f"X-Permitted-Cross-Domain-Policies: none\r\n"
            f"Referrer-Policy: no-referrer\r\n"
            f"Connection: close\r\n"
            f"\r\n"
        ).encode("ascii")
        writer.write(headers)
        if not head_only and status_code != 204:
            writer.write(body)
        await writer.drain()

    async def _close_writer(self, writer: asyncio.StreamWriter) -> None:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
