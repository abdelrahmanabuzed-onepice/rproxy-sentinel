"""Lightweight asyncio HTTP server for /health, /metrics, and /status JSON telemetry."""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any, Dict, Optional, Set
from urllib.parse import urlsplit

from .metrics import MetricsCollector
from .redaction import format_host, redact_text

logger = logging.getLogger("rproxy_sentinel.telemetry")

_HTTP_STATUS_REASONS = {
    200: "OK",
    400: "Bad Request",
    404: "Not Found",
    405: "Method Not Allowed",
    500: "Internal Server Error",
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
            path = urlsplit(target).path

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
            logger.exception("Telemetry handler error: %s", exc)
            try:
                await self._send_json(writer, 500, {"error": "Internal server error"})
            except Exception:
                pass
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
    ) -> None:
        body = text.encode("utf-8")
        reason = _HTTP_STATUS_REASONS.get(status_code, "OK")
        headers = (
            f"HTTP/1.1 {status_code} {reason}\r\n"
            f"Content-Type: {content_type}\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Connection: close\r\n"
            f"\r\n"
        ).encode("ascii")
        writer.write(headers)
        if not head_only:
            writer.write(body)
        await writer.drain()

    async def _close_writer(self, writer: asyncio.StreamWriter) -> None:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
