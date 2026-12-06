"""Integration tests for AsyncTCPReverseProxy using real asyncio echo servers on 127.0.0.1:0."""

from __future__ import annotations

import asyncio
import hashlib
import os
import socket
import time
from typing import List, Optional, Set

import pytest

from rproxy_sentinel.circuit_breaker import CircuitState
from rproxy_sentinel.config import (
    BackendConfig,
    CircuitBreakerConfig,
    HealthCheckConfig,
    ProxyConfig,
)
from rproxy_sentinel.proxy import AsyncTCPReverseProxy


class EchoServer:
    """Real asyncio TCP echo server bound to 127.0.0.1 ephemeral or fixed port."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        tag: Optional[bytes] = None,
        delay: float = 0.0,
    ) -> None:
        self.host = host
        self._requested_port = port
        self.tag = tag
        self.delay = delay
        self.server: Optional[asyncio.AbstractServer] = None
        self.port: int = port
        self.connections_handled: int = 0
        self.bytes_received: int = 0
        self._tasks: Set[asyncio.Task[None]] = set()

    async def start(self) -> int:
        self.server = await asyncio.start_server(
            self._handle,
            self.host,
            self._requested_port,
        )
        self.port = int(self.server.sockets[0].getsockname()[1])
        return self.port

    async def stop(self) -> None:
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()
            self.server = None
        if self._tasks:
            for t in list(self._tasks):
                t.cancel()
            await asyncio.gather(*list(self._tasks), return_exceptions=True)
            self._tasks.clear()

    def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.create_task(self._echo_loop(reader, writer))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _echo_loop(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.connections_handled += 1
        try:
            while True:
                data = await reader.read(65536)
                if not data:
                    break
                self.bytes_received += len(data)
                if self.delay > 0:
                    await asyncio.sleep(self.delay)
                if self.tag is not None:
                    writer.write(self.tag + b":" + data)
                else:
                    writer.write(data)
                await writer.drain()
        except asyncio.CancelledError:
            raise
        except OSError:
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass


async def _send_and_recv(host: str, port: int, payload: bytes) -> bytes:
    reader, writer = await asyncio.open_connection(host, port)
    try:
        writer.write(payload)
        await writer.drain()
        if writer.can_write_eof():
            writer.write_eof()
        chunks: List[bytes] = []
        while True:
            chunk = await asyncio.wait_for(reader.read(65536), timeout=5.0)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


def test_round_robin_distribution() -> None:
    async def run() -> None:
        servers = [EchoServer(tag=f"b{i}".encode()) for i in range(3)]
        ports = [await s.start() for s in servers]
        cfg = ProxyConfig(
            listen_host="127.0.0.1",
            listen_port=0,
            metrics_port=None,
            strategy="round_robin",
            health_check=HealthCheckConfig(enabled=False),
            backends=[BackendConfig("127.0.0.1", p, name=f"b{i}") for i, p in enumerate(ports)],
        )
        proxy = AsyncTCPReverseProxy(cfg)
        try:
            await proxy.start()
            responses = []
            for idx in range(6):
                resp = await _send_and_recv("127.0.0.1", proxy.listen_port, f"msg-{idx}".encode())
                responses.append(resp)

            assert responses == [
                b"b0:msg-0",
                b"b1:msg-1",
                b"b2:msg-2",
                b"b0:msg-3",
                b"b1:msg-4",
                b"b2:msg-5",
            ]
            assert [s.connections_handled for s in servers] == [2, 2, 2]
        finally:
            await proxy.stop()
            for s in servers:
                await s.stop()

    asyncio.run(run())


def test_least_connections_routing() -> None:
    async def run() -> None:
        b0 = EchoServer(tag=b"b0")
        b1 = EchoServer(tag=b"b1")
        p0 = await b0.start()
        p1 = await b1.start()

        cfg = ProxyConfig(
            listen_host="127.0.0.1",
            listen_port=0,
            metrics_port=None,
            strategy="least_connections",
            health_check=HealthCheckConfig(enabled=False),
            backends=[
                BackendConfig("127.0.0.1", p0, name="b0"),
                BackendConfig("127.0.0.1", p1, name="b1"),
            ],
        )
        proxy = AsyncTCPReverseProxy(cfg)
        try:
            await proxy.start()

            # Open 2 long-lived connections; first hits b0 (0 active -> 1), second hits b1 (0 active -> 1).
            r1, w1 = await asyncio.open_connection("127.0.0.1", proxy.listen_port)
            w1.write(b"hold1")
            await w1.drain()
            assert await asyncio.wait_for(r1.read(1024), timeout=2.0) == b"b0:hold1"

            r2, w2 = await asyncio.open_connection("127.0.0.1", proxy.listen_port)
            w2.write(b"hold2")
            await w2.drain()
            assert await asyncio.wait_for(r2.read(1024), timeout=2.0) == b"b1:hold2"

            # Close connection on b1 so b0 has 1 active and b1 has 0 active
            w2.close()
            await w2.wait_closed()
            # Yield briefly so proxy finishes closing b1 connection and decrements active_connections
            for _ in range(20):
                if proxy.metrics.backends[1].active_connections == 0:
                    break
                await asyncio.sleep(0.01)

            assert proxy.metrics.backends[0].active_connections == 1
            assert proxy.metrics.backends[1].active_connections == 0

            # Next 3 sequential requests must all route to b1 because b0 still has 1 active connection
            for i in range(3):
                resp = await _send_and_recv("127.0.0.1", proxy.listen_port, f"seq-{i}".encode())
                assert resp == f"b1:seq-{i}".encode()

            w1.close()
            await w1.wait_closed()
        finally:
            await proxy.stop()
            await b0.stop()
            await b1.stop()

    asyncio.run(run())


def test_automatic_failover_when_upstream_drops() -> None:
    async def run() -> None:
        b0 = EchoServer(tag=b"b0")
        b1 = EchoServer(tag=b"b1")
        p0 = await b0.start()
        p1 = await b1.start()

        cfg = ProxyConfig(
            listen_host="127.0.0.1",
            listen_port=0,
            metrics_port=None,
            strategy="round_robin",
            connect_timeout=0.5,
            health_check=HealthCheckConfig(enabled=False),
            circuit_breaker=CircuitBreakerConfig(failure_threshold=2, recovery_timeout=5.0),
            backends=[
                BackendConfig("127.0.0.1", p0, name="b0"),
                BackendConfig("127.0.0.1", p1, name="b1"),
            ],
        )
        proxy = AsyncTCPReverseProxy(cfg)
        try:
            await proxy.start()

            # Drop b0 before sending traffic
            await b0.stop()

            # Requests should transparently fail over to b1 without client failure
            for i in range(4):
                resp = await _send_and_recv("127.0.0.1", proxy.listen_port, f"ok-{i}".encode())
                assert resp == f"b1:ok-{i}".encode()

            assert proxy.metrics.backends[0].total_failures >= 1
            assert proxy.metrics.backends[0].circuit_breaker.state is CircuitState.OPEN
            assert b1.connections_handled == 4
        finally:
            await proxy.stop()
            await b0.stop()
            await b1.stop()

    asyncio.run(run())


def test_circuit_breaker_open_half_open_closed_recovery() -> None:
    async def run() -> None:
        b0 = EchoServer(tag=b"b0")
        b1 = EchoServer(tag=b"b1")
        p0 = await b0.start()
        p1 = await b1.start()

        cfg = ProxyConfig(
            listen_host="127.0.0.1",
            listen_port=0,
            metrics_port=None,
            strategy="round_robin",
            connect_timeout=0.4,
            health_check=HealthCheckConfig(enabled=False),
            circuit_breaker=CircuitBreakerConfig(
                failure_threshold=2,
                recovery_timeout=0.15,
                half_open_max_calls=1,
                success_threshold=1,
            ),
            backends=[
                BackendConfig("127.0.0.1", p0, name="b0"),
                BackendConfig("127.0.0.1", p1, name="b1"),
            ],
        )
        proxy = AsyncTCPReverseProxy(cfg)
        try:
            await proxy.start()

            # Stop b0 and send 2 requests to trip b0 circuit breaker to OPEN
            await b0.stop()
            assert await _send_and_recv("127.0.0.1", proxy.listen_port, b"1") == b"b1:1"
            assert await _send_and_recv("127.0.0.1", proxy.listen_port, b"2") == b"b1:2"
            assert await _send_and_recv("127.0.0.1", proxy.listen_port, b"3") == b"b1:3"

            assert proxy.metrics.backends[0].circuit_breaker.state is CircuitState.OPEN

            # Restart b0 on the exact same port while circuit is still OPEN
            b0_restarted = EchoServer(port=p0, tag=b"b0")
            await b0_restarted.start()
            try:
                # Immediately send a request; while OPEN, b0 must be skipped
                resp_during_open = await _send_and_recv("127.0.0.1", proxy.listen_port, b"open")
                assert resp_during_open == b"b1:open"
                assert b0_restarted.connections_handled == 0

                # Wait for recovery cooldown decay: OPEN -> HALF_OPEN
                await asyncio.sleep(0.20)
                assert proxy.metrics.backends[0].circuit_breaker.state is CircuitState.HALF_OPEN

                # Send next requests; probe hits b0, succeeds, transitions HALF_OPEN -> CLOSED
                seen = set()
                for i in range(4):
                    r = await _send_and_recv("127.0.0.1", proxy.listen_port, f"rec-{i}".encode())
                    seen.add(r.split(b":", 1)[0])

                assert b"b0" in seen
                assert b"b1" in seen
                assert proxy.metrics.backends[0].circuit_breaker.state is CircuitState.CLOSED
            finally:
                await b0_restarted.stop()
        finally:
            await proxy.stop()
            await b1.stop()

    asyncio.run(run())


def test_circuit_breaker_half_open_failure_reopens_under_proxy() -> None:
    async def run() -> None:
        b0 = EchoServer(tag=b"b0")
        b1 = EchoServer(tag=b"b1")
        p0 = await b0.start()
        p1 = await b1.start()

        cfg = ProxyConfig(
            listen_host="127.0.0.1",
            listen_port=0,
            metrics_port=None,
            strategy="round_robin",
            connect_timeout=0.3,
            health_check=HealthCheckConfig(enabled=False),
            circuit_breaker=CircuitBreakerConfig(
                failure_threshold=1,
                recovery_timeout=0.12,
                half_open_max_calls=1,
                success_threshold=1,
            ),
            backends=[
                BackendConfig("127.0.0.1", p0, name="b0"),
                BackendConfig("127.0.0.1", p1, name="b1"),
            ],
        )
        proxy = AsyncTCPReverseProxy(cfg)
        try:
            await proxy.start()
            await b0.stop()

            # First request hits b0 (fails -> OPEN) and fails over to b1
            assert await _send_and_recv("127.0.0.1", proxy.listen_port, b"fail-1") == b"b1:fail-1"
            assert proxy.metrics.backends[0].circuit_breaker.state is CircuitState.OPEN

            # Wait past recovery_timeout -> HALF_OPEN
            await asyncio.sleep(0.16)
            assert proxy.metrics.backends[0].circuit_breaker.state is CircuitState.HALF_OPEN

            # Next requests probe b0 (still down) -> HALF_OPEN -> OPEN, and client succeeds via b1
            for i in range(2):
                assert await _send_and_recv("127.0.0.1", proxy.listen_port, f"still-down-{i}".encode()) == (
                    f"b1:still-down-{i}".encode()
                )
            assert proxy.metrics.backends[0].circuit_breaker.state is CircuitState.OPEN
        finally:
            await proxy.stop()
            await b1.stop()

    asyncio.run(run())


def test_bidirectional_byte_accurate_forwarding() -> None:
    async def run() -> None:
        b0 = EchoServer(tag=None)
        p0 = await b0.start()

        cfg = ProxyConfig(
            listen_host="127.0.0.1",
            listen_port=0,
            metrics_port=None,
            buffer_size=8192,
            health_check=HealthCheckConfig(enabled=False),
            backends=[BackendConfig("127.0.0.1", p0, name="b0")],
        )
        proxy = AsyncTCPReverseProxy(cfg)
        try:
            await proxy.start()

            # 256 KiB random binary payload (32x buffer_size)
            payload = os.urandom(256 * 1024)
            expected_digest = hashlib.sha256(payload).hexdigest()

            reader, writer = await asyncio.open_connection("127.0.0.1", proxy.listen_port)
            # Send in chunks concurrently while reading echoed bytes to avoid socket deadlock
            async def writer_coro() -> None:
                step = 16384
                for offset in range(0, len(payload), step):
                    writer.write(payload[offset : offset + step])
                    await writer.drain()
                if writer.can_write_eof():
                    writer.write_eof()

            async def reader_coro() -> bytes:
                chunks: List[bytes] = []
                while True:
                    chunk = await asyncio.wait_for(reader.read(16384), timeout=5.0)
                    if not chunk:
                        break
                    chunks.append(chunk)
                return b"".join(chunks)

            _, echoed = await asyncio.gather(writer_coro(), reader_coro())
            writer.close()
            await writer.wait_closed()

            assert len(echoed) == len(payload)
            assert hashlib.sha256(echoed).hexdigest() == expected_digest

            # Wait briefly for proxy handler cleanup
            for _ in range(20):
                if proxy.metrics.active_connections == 0:
                    break
                await asyncio.sleep(0.01)

            snap = proxy.metrics.snapshot()
            assert snap["total_bytes_in"] == len(payload)
            assert snap["total_bytes_out"] == len(payload)
            assert snap["backends"][0]["bytes_in"] == len(payload)
            assert snap["backends"][0]["bytes_out"] == len(payload)
            assert snap["total_errors"] == 0
        finally:
            await proxy.stop()
            await b0.stop()

    asyncio.run(run())


def test_active_health_checker_unhealthy_and_recovery() -> None:
    async def run() -> None:
        b0 = EchoServer(tag=b"b0")
        p0 = await b0.start()

        cfg = ProxyConfig(
            listen_host="127.0.0.1",
            listen_port=0,
            metrics_port=None,
            health_check=HealthCheckConfig(
                enabled=True,
                interval_seconds=0.05,
                timeout_seconds=0.2,
                unhealthy_threshold=2,
                healthy_threshold=1,
            ),
            backends=[BackendConfig("127.0.0.1", p0, name="b0")],
        )
        proxy = AsyncTCPReverseProxy(cfg)
        try:
            await proxy.start()
            await proxy.health_checker.probe_once()
            assert proxy.metrics.backends[0].healthy is True

            # Drop backend and wait for 2 probe intervals
            await b0.stop()
            for _ in range(30):
                if not proxy.metrics.backends[0].healthy:
                    break
                await asyncio.sleep(0.03)
            assert proxy.metrics.backends[0].healthy is False

            # Restart backend on same port and verify recovery
            b0_up = EchoServer(port=p0, tag=b"b0")
            await b0_up.start()
            try:
                for _ in range(30):
                    if proxy.metrics.backends[0].healthy:
                        break
                    await asyncio.sleep(0.03)
                assert proxy.metrics.backends[0].healthy is True
            finally:
                await b0_up.stop()
        finally:
            await proxy.stop()

    asyncio.run(run())


def test_idle_timeout_closes_stalled_connection() -> None:
    async def run() -> None:
        b0 = EchoServer(tag=b"b0")
        p0 = await b0.start()

        cfg = ProxyConfig(
            listen_host="127.0.0.1",
            listen_port=0,
            metrics_port=None,
            idle_timeout=0.12,
            health_check=HealthCheckConfig(enabled=False),
            backends=[BackendConfig("127.0.0.1", p0)],
        )
        proxy = AsyncTCPReverseProxy(cfg)
        try:
            await proxy.start()
            reader, writer = await asyncio.open_connection("127.0.0.1", proxy.listen_port)
            # Send nothing and wait for proxy idle timeout to close connection
            eof = await asyncio.wait_for(reader.read(1024), timeout=2.0)
            assert eof == b""
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass
        finally:
            await proxy.stop()
            await b0.stop()

    asyncio.run(run())


def test_graceful_shutdown_without_task_leaks() -> None:
    async def run() -> None:
        # Echo server with small delay and held-open connection
        b0 = EchoServer(tag=b"b0", delay=0.05)
        p0 = await b0.start()

        cfg = ProxyConfig(
            listen_host="127.0.0.1",
            listen_port=0,
            metrics_port=0,
            shutdown_drain_timeout=0.1,
            health_check=HealthCheckConfig(enabled=True, interval_seconds=0.05),
            backends=[BackendConfig("127.0.0.1", p0)],
        )
        proxy = AsyncTCPReverseProxy(cfg)
        await proxy.start()

        # Completed request
        assert await _send_and_recv("127.0.0.1", proxy.listen_port, b"ping") == b"b0:ping"

        # Open an in-flight connection left open during shutdown to exercise drain + cancellation
        reader, writer = await asyncio.open_connection("127.0.0.1", proxy.listen_port)
        writer.write(b"inflight")
        await writer.drain()
        assert await asyncio.wait_for(reader.read(1024), timeout=2.0) == b"b0:inflight"

        t_stop_start = time.monotonic()
        await proxy.stop()
        elapsed_stop = time.monotonic() - t_stop_start
        assert elapsed_stop < 2.0
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        await b0.stop()

        assert proxy.active_task_count == 0
        current = asyncio.current_task()
        proxy_tasks = [
            t
            for t in asyncio.all_tasks()
            if t is not current and not t.done() and t.get_name().startswith("rproxy-")
        ]
        assert proxy_tasks == []

        # Allow Windows IOCP accept_coro cancellation to settle on the proactor loop
        for _ in range(10):
            lingering = [t for t in asyncio.all_tasks() if t is not current and not t.done()]
            if not lingering:
                break
            await asyncio.sleep(0.01)
        assert lingering == []

    asyncio.run(run())


def test_connect_timeout_triggers_failover_and_circuit_breaker(monkeypatch: pytest.MonkeyPatch) -> None:
    async def run() -> None:
        b0 = EchoServer(tag=b"b0")
        b1 = EchoServer(tag=b"b1")
        p0 = await b0.start()
        p1 = await b1.start()

        real_open_connection = asyncio.open_connection

        async def stalled_open_connection(host: str, port: int, *args: object, **kwargs: object):
            if port == p0:
                await asyncio.sleep(5.0)
            return await real_open_connection(host, port, *args, **kwargs)

        monkeypatch.setattr(asyncio, "open_connection", stalled_open_connection)

        cfg = ProxyConfig(
            listen_host="127.0.0.1",
            listen_port=0,
            metrics_port=None,
            strategy="round_robin",
            connect_timeout=0.1,
            health_check=HealthCheckConfig(enabled=False),
            circuit_breaker=CircuitBreakerConfig(failure_threshold=1, recovery_timeout=5.0),
            backends=[
                BackendConfig("127.0.0.1", p0, name="slow-b0"),
                BackendConfig("127.0.0.1", p1, name="fast-b1"),
            ],
        )
        proxy = AsyncTCPReverseProxy(cfg)
        try:
            await proxy.start()
            # Use real_open_connection for the client side so it isn't affected by stall
            reader, writer = await real_open_connection("127.0.0.1", proxy.listen_port)
            writer.write(b"hello")
            await writer.drain()
            if writer.can_write_eof():
                writer.write_eof()
            resp = await asyncio.wait_for(reader.read(1024), timeout=2.0)
            writer.close()
            await writer.wait_closed()

            assert resp == b"b1:hello"
            assert proxy.metrics.backends[0].total_failures == 1
            assert proxy.metrics.backends[0].last_error == "TimeoutError"
            assert proxy.metrics.backends[0].circuit_breaker.state is CircuitState.OPEN
        finally:
            await proxy.stop()
            await b0.stop()
            await b1.stop()

    asyncio.run(run())


def test_ipv6_loopback_end_to_end_forwarding() -> None:
    if not socket.has_ipv6:
        pytest.skip("IPv6 not supported in this environment")
    probe_sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    try:
        probe_sock.bind(("::1", 0))
    except OSError:
        pytest.skip("IPv6 ::1 loopback unavailable")
    finally:
        probe_sock.close()

    async def run() -> None:
        b0 = EchoServer(host="::1", tag=b"v6")
        p0 = await b0.start()

        cfg = ProxyConfig(
            listen_host="::1",
            listen_port=0,
            metrics_host="::1",
            metrics_port=0,
            health_check=HealthCheckConfig(enabled=False),
            backends=[BackendConfig("::1", p0, name="v6-backend")],
        )
        proxy = AsyncTCPReverseProxy(cfg)
        try:
            await proxy.start()
            resp = await _send_and_recv("::1", proxy.listen_port, b"ipv6-ping")
            assert resp == b"v6:ipv6-ping"
            assert proxy.metrics_port is not None
        finally:
            await proxy.stop()
            await b0.stop()

    asyncio.run(run())


def test_partial_start_failure_cleans_up_resources() -> None:
    async def run() -> None:
        b0 = EchoServer(tag=b"b0")
        p0 = await b0.start()

        # Occupy a TCP port so TelemetryServer.start() fails inside proxy.start()
        occupied = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        occupied.bind(("127.0.0.1", 0))
        occupied.listen(1)
        occupied_port = occupied.getsockname()[1]

        cfg = ProxyConfig(
            listen_host="127.0.0.1",
            listen_port=0,
            metrics_host="127.0.0.1",
            metrics_port=occupied_port,
            health_check=HealthCheckConfig(enabled=True, interval_seconds=0.1),
            backends=[BackendConfig("127.0.0.1", p0)],
        )
        proxy = AsyncTCPReverseProxy(cfg)
        try:
            with pytest.raises(OSError):
                await proxy.start()

            current = asyncio.current_task()
            proxy_tasks = [
                t
                for t in asyncio.all_tasks()
                if t is not current and not t.done() and t.get_name().startswith("rproxy-")
            ]
            assert proxy_tasks == []
            assert proxy._server is None
        finally:
            occupied.close()
            await b0.stop()

    asyncio.run(run())


def test_proxy_max_connections_rejects_excess_and_tracks_errors() -> None:
    async def run() -> None:
        backend = EchoServer(delay=0.25)
        b_port = await backend.start()
        cfg = ProxyConfig(
            listen_host="127.0.0.1",
            listen_port=0,
            metrics_host="127.0.0.1",
            metrics_port=0,
            max_connections=1,
            health_check=HealthCheckConfig(enabled=False),
            backends=[BackendConfig("127.0.0.1", b_port)],
        )
        proxy = AsyncTCPReverseProxy(cfg)
        await proxy.start()
        try:
            r1, w1 = await asyncio.open_connection("127.0.0.1", proxy.listen_port)
            w1.write(b"first")
            await w1.drain()
            await asyncio.sleep(0.05)

            # Second simultaneous connection exceeds max_connections=1 and is closed promptly
            r2, w2 = await asyncio.open_connection("127.0.0.1", proxy.listen_port)
            eof_data = await asyncio.wait_for(r2.read(64), timeout=1.5)
            assert eof_data == b""
            w2.close()
            try:
                await w2.wait_closed()
            except Exception:
                pass

            reply = await asyncio.wait_for(r1.read(64), timeout=2.0)
            assert reply == b"first"
            w1.close()
            await w1.wait_closed()
            assert proxy.metrics.total_errors >= 1
        finally:
            await proxy.stop()
            await backend.stop()

    asyncio.run(run())

