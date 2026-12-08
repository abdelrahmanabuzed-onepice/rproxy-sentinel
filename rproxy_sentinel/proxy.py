"""High-performance non-blocking asyncio TCP reverse proxy and load balancer."""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import time
from typing import Dict, List, Optional, Set, Tuple

from .balancer import LoadBalancer
from .config import ProxyConfig
from .health import HealthChecker
from .metrics import BackendState, MetricsCollector
from .redaction import format_host, redact_text
from .telemetry import TelemetryServer

logger = logging.getLogger("rproxy_sentinel.proxy")


class AsyncTCPReverseProxy:
    """Asyncio TCP Reverse Proxy with load balancing, health checks, circuit breaking, and telemetry."""

    def __init__(self, config: ProxyConfig) -> None:
        self.config = config
        self.metrics = MetricsCollector.from_configs(
            backends=config.backends,
            cb_config=config.circuit_breaker,
            strategy=config.strategy,
            listen_host=config.listen_host,
            listen_port=config.listen_port,
            redact_public_ips=config.redact_public_ips,
            health_check_interval_seconds=(
                config.health_check.interval_seconds if config.health_check.enabled else None
            ),
        )
        self.balancer = LoadBalancer(self.metrics.backends, strategy=config.strategy)
        self.health_checker = HealthChecker(
            backends=self.metrics.backends,
            config=config.health_check,
            redact_public_ips=config.redact_public_ips,
        )
        self.telemetry: Optional[TelemetryServer] = (
            TelemetryServer(
                metrics=self.metrics,
                host=config.metrics_host,
                port=config.metrics_port,
            )
            if config.metrics_port is not None
            else None
        )
        self._server: Optional[asyncio.AbstractServer] = None
        self._active_tasks: Set[asyncio.Task[None]] = set()
        self._active_per_ip: Dict[str, int] = {}
        self._allowed_networks: Tuple[ipaddress._BaseNetwork, ...] = tuple(
            ipaddress.ip_network(cidr, strict=False) for cidr in config.allowed_client_cidrs
        )
        self._running = False

    @property
    def listen_port(self) -> int:
        if self._server and self._server.sockets:
            return int(self._server.sockets[0].getsockname()[1])
        return self.config.listen_port

    @property
    def metrics_port(self) -> Optional[int]:
        if self.telemetry is None:
            return None
        return self.telemetry.port

    @property
    def active_task_count(self) -> int:
        return len(self._active_tasks)

    async def start(self) -> None:
        if self._running:
            return
        self._server = await asyncio.start_server(
            self._on_client_connected,
            self.config.listen_host,
            self.config.listen_port,
        )
        self.metrics.listen_port = self.listen_port
        self._running = True

        try:
            self.health_checker.start()
            if self.telemetry is not None:
                await self.telemetry.start()
        except Exception:
            await self.stop()
            raise

        host_label = format_host(self.config.listen_host, redact=self.config.redact_public_ips)
        if ":" in host_label and not host_label.startswith("["):
            host_label = f"[{host_label}]"
        logger.info(
            "rproxy-sentinel listening on %s:%d (strategy=%s, backends=%d)",
            host_label,
            self.listen_port,
            self.config.strategy,
            len(self.metrics.backends),
        )

    async def stop(self) -> None:
        if not self._running and self._server is None:
            return
        self._running = False

        if self._server is not None:
            self._server.close()

        await self.health_checker.stop()

        if self._active_tasks:
            pending_tasks = list(self._active_tasks)
            if self.config.shutdown_drain_timeout > 0:
                _, still_pending = await asyncio.wait(
                    pending_tasks,
                    timeout=self.config.shutdown_drain_timeout,
                )
            else:
                still_pending = set(pending_tasks)

            if still_pending:
                logger.warning("Drain timeout reached; cancelling %d active connection(s)", len(still_pending))
                for task in still_pending:
                    task.cancel()
                await asyncio.gather(*still_pending, return_exceptions=True)

            self._active_tasks.clear()

        if self._server is not None:
            await self._server.wait_closed()
            self._server = None

        if self.telemetry is not None:
            await self.telemetry.stop()

        await asyncio.sleep(0)
        logger.info("rproxy-sentinel stopped cleanly")

    async def __aenter__(self) -> "AsyncTCPReverseProxy":
        await self.start()
        return self

    async def __aexit__(self, exc_type: object, exc: object, tb: object) -> None:
        await self.stop()

    @staticmethod
    def _extract_peer_ip(client_writer: asyncio.StreamWriter) -> str:
        peer = client_writer.get_extra_info("peername")
        raw_ip = str(peer[0]) if isinstance(peer, tuple) and peer else ""
        if not raw_ip:
            return ""
        candidate = raw_ip.strip("[]").split("%", 1)[0]
        try:
            addr = ipaddress.ip_address(candidate)
            if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
                return str(addr.ipv4_mapped)
            return str(addr)
        except ValueError:
            return candidate

    def _is_client_ip_allowed(self, peer_ip: str) -> bool:
        if not self._allowed_networks:
            return True
        if not peer_ip:
            return False
        try:
            addr = ipaddress.ip_address(peer_ip)
        except ValueError:
            return False
        return any(addr in net for net in self._allowed_networks)

    def _release_peer_ip(self, peer_ip: str) -> None:
        if not peer_ip or peer_ip not in self._active_per_ip:
            return
        remaining = self._active_per_ip[peer_ip] - 1
        if remaining <= 0:
            del self._active_per_ip[peer_ip]
        else:
            self._active_per_ip[peer_ip] = remaining

    def _on_client_connected(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
    ) -> None:
        if not self._running:
            self.metrics.record_rejected(count_as_error=False)
            client_writer.close()
            return
        peer_ip = self._extract_peer_ip(client_writer)
        safe_peer = format_host(peer_ip, redact=self.config.redact_public_ips) if peer_ip else "unknown"

        if not self._is_client_ip_allowed(peer_ip):
            self.metrics.record_rejected(count_as_error=False)
            logger.warning("Connection rejected by allowed_client_cidrs policy from %s", safe_peer)
            client_writer.close()
            return

        if self.config.max_connections > 0 and len(self._active_tasks) >= self.config.max_connections:
            self.metrics.record_rejected(count_as_error=True)
            logger.warning(
                "Connection rejected: active connections (%d) reached max_connections=%d",
                len(self._active_tasks),
                self.config.max_connections,
            )
            client_writer.close()
            return

        counted_per_ip = False
        if self.config.max_connections_per_ip > 0 and peer_ip:
            per_ip_count = self._active_per_ip.get(peer_ip, 0)
            if per_ip_count >= self.config.max_connections_per_ip:
                self.metrics.record_rejected(count_as_error=True)
                logger.warning(
                    "Connection rejected: peer %s reached max_connections_per_ip=%d",
                    safe_peer,
                    self.config.max_connections_per_ip,
                )
                client_writer.close()
                return
            self._active_per_ip[peer_ip] = per_ip_count + 1
            counted_per_ip = True

        task = asyncio.create_task(
            self._handle_client(client_reader, client_writer, peer_ip=peer_ip),
            name="rproxy-client-conn",
        )
        self._active_tasks.add(task)

        def _cleanup_conn_task(finished: asyncio.Task[None]) -> None:
            self._active_tasks.discard(finished)
            if counted_per_ip:
                self._release_peer_ip(peer_ip)

        task.add_done_callback(_cleanup_conn_task)

    async def _handle_client(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        peer_ip: str = "",
    ) -> None:
        entered_active = False
        backend_reader: Optional[asyncio.StreamReader] = None
        backend_writer: Optional[asyncio.StreamWriter] = None
        selected_backend: Optional[BackendState] = None

        try:
            self.metrics.active_connections += 1
            self.metrics.total_connections += 1
            entered_active = True
            excluded: Set[int] = set()
            total_backends = len(self.metrics.backends)

            for _ in range(total_backends):
                selection = self.balancer.select(exclude=excluded)
                if selection is None:
                    break

                backend, acquired_state = selection
                conn_t0 = asyncio.get_running_loop().time()
                try:
                    backend_reader, backend_writer = await asyncio.wait_for(
                        asyncio.open_connection(backend.host, backend.port),
                        timeout=self.config.connect_timeout,
                    )
                    backend.record_connect_latency((asyncio.get_running_loop().time() - conn_t0) * 1000.0)
                    backend.last_success_monotonic = time.monotonic()
                    backend.circuit_breaker.record_success(acquired_state)
                    selected_backend = backend
                    break
                except asyncio.CancelledError:
                    backend.circuit_breaker.release(acquired_state)
                    raise
                except (OSError, asyncio.TimeoutError) as exc:
                    backend.total_failures += 1
                    err_msg = redact_text(
                        str(exc) or exc.__class__.__name__,
                        redact=self.config.redact_public_ips,
                    )
                    backend.last_error = err_msg
                    new_state = backend.circuit_breaker.record_failure(acquired_state)
                    excluded.add(backend.index)
                    logger.warning(
                        "Connect failed for backend %s (%s:%d): %s [circuit=%s]",
                        backend.display_label(self.config.redact_public_ips),
                        format_host(backend.host, redact=self.config.redact_public_ips),
                        backend.port,
                        err_msg,
                        new_state.value,
                    )

            if selected_backend is None or backend_reader is None or backend_writer is None:
                self.metrics.record_error()
                logger.error("No healthy upstream backend available; closing client connection")
                return

            selected_backend.active_connections += 1
            selected_backend.total_connections += 1
            bytes_out_before = selected_backend.bytes_out
            try:
                relay_failed = await self._relay_streams(
                    client_reader=client_reader,
                    client_writer=client_writer,
                    backend_reader=backend_reader,
                    backend_writer=backend_writer,
                    backend=selected_backend,
                )
                if relay_failed and selected_backend.bytes_out == bytes_out_before:
                    selected_backend.total_failures += 1
                    selected_backend.last_error = "Upstream reset before payload transfer"
                    selected_backend.circuit_breaker.record_failure(None)
            finally:
                selected_backend.active_connections -= 1
                await self._close_writer(backend_writer)

        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self.metrics.record_error()
            logger.debug(
                "Connection relay error: %s",
                redact_text(str(exc), redact=self.config.redact_public_ips),
            )
        finally:
            if entered_active:
                self.metrics.active_connections -= 1
            await self._close_writer(client_writer)

    async def _relay_streams(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        backend_reader: asyncio.StreamReader,
        backend_writer: asyncio.StreamWriter,
        backend: BackendState,
    ) -> bool:
        loop = asyncio.get_running_loop()
        last_activity = [loop.time()]
        relay_error = False

        c2b = asyncio.create_task(
            self._pipe(
                reader=client_reader,
                writer=backend_writer,
                backend=backend,
                direction="in",
                last_activity=last_activity,
            ),
            name="rproxy-pipe-c2b",
        )
        b2c = asyncio.create_task(
            self._pipe(
                reader=backend_reader,
                writer=client_writer,
                backend=backend,
                direction="out",
                last_activity=last_activity,
            ),
            name="rproxy-pipe-b2c",
        )

        try:
            done, pending = await asyncio.wait({c2b, b2c}, return_when=asyncio.FIRST_COMPLETED)

            first_exc: Optional[BaseException] = None
            for task in done:
                exc = task.exception()
                if exc is not None and first_exc is None:
                    first_exc = exc

            if first_exc is not None:
                for task in pending:
                    task.cancel()
                await asyncio.gather(*pending, return_exceptions=True)
                if isinstance(first_exc, asyncio.CancelledError):
                    raise first_exc
                self.metrics.record_error()
                return True

            if pending:
                results = await asyncio.gather(*pending, return_exceptions=True)
                for res in results:
                    if isinstance(res, asyncio.CancelledError):
                        raise res
                    if isinstance(res, Exception):
                        self.metrics.record_error()
                        relay_error = True
        except asyncio.CancelledError:
            for task in (c2b, b2c):
                if not task.done():
                    task.cancel()
            await asyncio.gather(c2b, b2c, return_exceptions=True)
            raise
        return relay_error

    async def _pipe(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        backend: BackendState,
        direction: str,
        last_activity: List[float],
    ) -> None:
        loop = asyncio.get_running_loop()
        idle_timeout = self.config.idle_timeout
        buf_size = self.config.buffer_size

        while True:
            remaining = idle_timeout - (loop.time() - last_activity[0])
            if remaining <= 0:
                raise asyncio.TimeoutError("Connection idle timeout exceeded")

            try:
                data = await asyncio.wait_for(reader.read(buf_size), timeout=remaining)
            except asyncio.TimeoutError:
                if loop.time() - last_activity[0] >= idle_timeout:
                    raise
                continue

            if not data:
                if writer.can_write_eof():
                    try:
                        writer.write_eof()
                        await writer.drain()
                    except (OSError, RuntimeError):
                        pass
                return

            last_activity[0] = loop.time()
            writer.write(data)
            await writer.drain()

            byte_count = len(data)
            if direction == "in":
                backend.bytes_in += byte_count
                self.metrics.total_bytes_in += byte_count
            else:
                backend.bytes_out += byte_count
                self.metrics.total_bytes_out += byte_count

    async def _close_writer(self, writer: asyncio.StreamWriter) -> None:
        if writer.is_closing():
            return
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
