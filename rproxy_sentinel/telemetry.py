"""Lightweight asyncio HTTP server for /health, /metrics, and /status JSON telemetry."""

from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path
from typing import Any, Dict, Optional, Set
from urllib.parse import urlsplit

from .metrics import MetricsCollector
from .redaction import format_host, redact_text

logger = logging.getLogger("rproxy_sentinel.telemetry")

_DASHBOARD_CSP = (
    "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
    "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"
)
_DASHBOARD_PATH = Path(__file__).with_name("templates") / "dashboard.html"


def _load_dashboard_html() -> str:
    if _DASHBOARD_PATH.is_file():
        return _DASHBOARD_PATH.read_text(encoding="utf-8")
    return "<!DOCTYPE html><html><body><h1>RProxy Sentinel Telemetry HUD</h1><p>Use /metrics for JSON.</p></body></html>"


_HTTP_STATUS_REASONS = {
    200: "OK",
    204: "No Content",
    400: "Bad Request",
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
        self._metrics = metrics
        self._host = host
        self._port = port
        self._server: Optional[asyncio.AbstractServer] = None
        self._tasks: Set[asyncio.Task[None]] = set()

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
            if any(ch in target for ch in ("\r", "\n", "\x00")):
                await self._send_json(writer, 400, {"error": "Malformed request target"})
                return
            try:
                path = urlsplit(target).path
            except ValueError:
                await self._send_json(writer, 400, {"error": "Malformed request target"})
                return

            if method not in ("GET", "HEAD"):
                await self._send_json(
                    writer,
                    405,
                    {"error": "Method not allowed"},
                    head_only=(method == "HEAD"),
                )
                return

            head_only = method == "HEAD"
            if path == "/health":
                snap = self._metrics.snapshot()
                payload: Dict[str, Any] = {
                    "status": snap["status"],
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
                logger.debug("Telemetry 500 response send skipped: %s", send_exc)
        finally:
            await self._close_writer(writer)

    async def _send_json(
        self,
        writer: asyncio.StreamWriter,
        status_code: int,
        payload: Dict[str, Any],
        head_only: bool = False,
    ) -> None:
        await self._send_text(
            writer,
            status_code,
            json.dumps(payload, indent=2) + "\n",
            content_type="application/json; charset=utf-8",
            head_only=head_only,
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
    ) -> None:
        body = b"" if status_code == 204 else text.encode("utf-8")
        reason = _HTTP_STATUS_REASONS.get(status_code, "OK")
        content_length_line = f"Content-Length: {len(body)}\r\n" if status_code != 204 else ""
        headers = (
            f"HTTP/1.1 {status_code} {reason}\r\n"
            f"Content-Type: {content_type}\r\n"
            f"{content_length_line}"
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
