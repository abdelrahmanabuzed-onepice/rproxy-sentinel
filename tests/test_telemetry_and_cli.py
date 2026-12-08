"""Integration & unit tests for telemetry HTTP server and CLI entrypoint."""

from __future__ import annotations

import asyncio
import json
import os
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Tuple

import pytest

from rproxy_sentinel.cli import build_config_from_args, build_parser, fetch_status, main
from rproxy_sentinel.config import BackendConfig, HealthCheckConfig, ProxyConfig
from rproxy_sentinel.proxy import AsyncTCPReverseProxy
from rproxy_sentinel.redaction import REDACTED_IP


def _http_get(url: str) -> Tuple[int, dict]:
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=3.0) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def test_telemetry_endpoints_and_ip_redaction() -> None:
    async def run() -> None:
        cfg = ProxyConfig(
            listen_host="127.0.0.1",
            listen_port=0,
            metrics_host="127.0.0.1",
            metrics_port=0,
            redact_public_ips=True,
            health_check=HealthCheckConfig(enabled=False),
            backends=[
                BackendConfig(host="127.0.0.1", port=9001, name="local-node"),
                BackendConfig(host="93.184.216.34", port=443),
                BackendConfig(host="::ffff:8.8.8.8", port=8443),
            ],
        )
        proxy = AsyncTCPReverseProxy(cfg)
        try:
            await proxy.start()
            assert proxy.metrics_port is not None
            base_url = f"http://127.0.0.1:{proxy.metrics_port}"

            status_h, health_body = await asyncio.to_thread(_http_get, f"{base_url}/health")
            assert status_h == 200
            assert health_body["status"] == "healthy"
            assert health_body["total_backends"] == 3

            status_m, metrics_body = await asyncio.to_thread(_http_get, f"{base_url}/metrics")
            assert status_m == 200
            assert metrics_body["strategy"] == "round_robin"
            assert metrics_body["listen_host"] == "127.0.0.1"
            assert metrics_body["backends"][0]["host"] == "127.0.0.1"
            assert "connect_latency_ms" in metrics_body["backends"][0]
            # Public IPs (including IPv4-mapped IPv6) must be redacted in telemetry JSON
            assert metrics_body["backends"][1]["host"] == REDACTED_IP
            assert metrics_body["backends"][2]["host"] == REDACTED_IP
            assert "recent_window" in metrics_body
            assert "emergency_mode" in metrics_body
            assert "check_age_seconds" in metrics_body["backends"][0]
            assert "stale" in metrics_body["backends"][0]
            serialized = json.dumps(metrics_body)
            assert "93.184.216.34" not in serialized
            assert "8.8.8.8" not in serialized

            def _get_text(u: str, expected_mime: str) -> str:
                with urllib.request.urlopen(u, timeout=3.0) as resp:
                    assert resp.status == 200
                    assert expected_mime in resp.headers.get("Content-Type", "")
                    return resp.read().decode("utf-8")

            prom_txt = await asyncio.to_thread(_get_text, f"{base_url}/prometheus", "text/plain")
            assert "rproxy_active_connections" in prom_txt
            assert "rproxy_recent_errors_60s" in prom_txt
            assert "rproxy_recent_rejected_60s" in prom_txt
            assert "rproxy_backend_check_age_seconds" in prom_txt
            assert "rproxy_backend_connect_p95_ms" in prom_txt
            assert "93.184.216.34" not in prom_txt
            assert "8.8.8.8" not in prom_txt
            assert REDACTED_IP in prom_txt

            dash_html = await asyncio.to_thread(_get_text, f"{base_url}/dashboard", "text/html")
            assert "RProxy Sentinel" in dash_html
            assert "tabular-nums" in dash_html

            status_404, err_body = await asyncio.to_thread(_http_get, f"{base_url}/backend/8.8.4.4")
            assert status_404 == 404
            assert "error" in err_body
            assert "8.8.4.4" not in err_body["path"]
            assert REDACTED_IP in err_body["path"]

            cli_output = await asyncio.to_thread(fetch_status, f"{base_url}/status")
            parsed_cli = json.loads(cli_output)
            assert parsed_cli["total_backends"] == 3
            exit_code = await asyncio.to_thread(
                main,
                ["--status", "--metrics-url", f"{base_url}/metrics"],
            )
            assert exit_code == 0
        finally:
            await proxy.stop()

    asyncio.run(run())


def test_cli_config_and_validation(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    parser = build_parser()
    args = parser.parse_args(
        [
            "--listen-port",
            "8099",
            "--strategy",
            "least_connections",
            "--backend",
            "127.0.0.1:9001",
            "--backend",
            "127.0.0.1:9002",
            "--no-metrics",
        ]
    )
    cfg = build_config_from_args(args)
    assert cfg.listen_host == "127.0.0.1"
    assert cfg.listen_port == 8099
    assert cfg.strategy == "least_connections"
    assert cfg.metrics_port is None
    assert len(cfg.backends) == 2

    # Missing config and backends -> exit code 2
    assert main([]) == 2

    # Non-existent config path -> exit code 2
    assert main(["--config", str(tmp_path / "missing.json")]) == 2

    # --status failure must redact public IP from URL & error
    rc_status = main(["--status", "--metrics-url", "http://8.8.8.8:1/metrics"])
    assert rc_status == 1
    captured = capsys.readouterr()
    assert "8.8.8.8" not in captured.err
    assert REDACTED_IP in captured.err


def _reserve_ephemeral_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = int(sock.getsockname()[1])
    sock.close()
    return port


def test_cli_subprocess_status_and_graceful_signal_shutdown(tmp_path: Path) -> None:
    proxy_port = _reserve_ephemeral_port()
    metrics_port = _reserve_ephemeral_port()
    while metrics_port == proxy_port:
        metrics_port = _reserve_ephemeral_port()

    cfg_path = tmp_path / "cli_cfg.json"
    cfg_path.write_text(
        json.dumps(
            {
                "listen_host": "127.0.0.1",
                "listen_port": proxy_port,
                "metrics_host": "127.0.0.1",
                "metrics_port": metrics_port,
                "health_check": {"enabled": False},
                "backends": ["127.0.0.1:9999"],
            }
        ),
        encoding="utf-8",
    )

    repo_root = str(Path(__file__).resolve().parents[1])
    popen_kwargs = {
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "cwd": repo_root,
    }
    if os.name == "nt":
        popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP

    proc = subprocess.Popen(
        [sys.executable, "-m", "rproxy_sentinel", "--config", str(cfg_path)],
        **popen_kwargs,
    )
    try:
        # Wait until telemetry HTTP endpoint responds
        ready = False
        for _ in range(50):
            if proc.poll() is not None:
                break
            try:
                status_code, body = _http_get(f"http://127.0.0.1:{metrics_port}/health")
                if status_code == 200 and body["total_backends"] == 1:
                    ready = True
                    break
            except Exception:
                time.sleep(0.05)
        assert ready, f"CLI subprocess failed to start: stderr={proc.stderr.read() if proc.stderr else ''}"

        # Query status using a separate CLI --status invocation
        status_proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "rproxy_sentinel",
                "--status",
                "--metrics-url",
                f"http://127.0.0.1:{metrics_port}/metrics",
            ],
            capture_output=True,
            text=True,
            timeout=5,
            cwd=repo_root,
        )
        assert status_proc.returncode == 0
        parsed = json.loads(status_proc.stdout)
        assert parsed["listen_port"] == proxy_port

        # Terminate gracefully with OS signal
        if os.name == "nt":
            proc.send_signal(signal.CTRL_BREAK_EVENT)
        else:
            proc.send_signal(signal.SIGINT)

        _, err_out = proc.communicate(timeout=5)
        assert proc.returncode == 0
        assert "rproxy-sentinel stopped cleanly" in err_out
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)


def test_cli_check_and_probe_backends(capsys: pytest.CaptureFixture[str]) -> None:
    # Dry-run config validation redacts public IP without opening listening sockets
    rc_check = main(["--backend", "8.8.8.8:443", "--check"])
    assert rc_check == 0
    out_check = capsys.readouterr().out
    parsed_check = json.loads(out_check)
    assert parsed_check["valid"] is True
    assert parsed_check["probed"] is False
    assert parsed_check["backends"][0]["host"] == REDACTED_IP
    assert "8.8.8.8" not in out_check

    # Probe mode: reachable local listener returns 0; closed local port returns 1
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        open_port = int(srv.getsockname()[1])

        rc_ok = main(["--backend", f"127.0.0.1:{open_port}", "--connect-timeout", "0.5", "--probe"])
        assert rc_ok == 0
        parsed_ok = json.loads(capsys.readouterr().out)
        assert parsed_ok["probed"] is True
        assert parsed_ok["all_backends_reachable"] is True
        assert parsed_ok["backends"][0]["reachable"] is True

        closed_port = _reserve_ephemeral_port()
        rc_fail = main(["--backend", f"127.0.0.1:{closed_port}", "--connect-timeout", "0.2", "--probe"])
        assert rc_fail == 1
        parsed_fail = json.loads(capsys.readouterr().out)
        assert parsed_fail["all_backends_reachable"] is False
        assert parsed_fail["backends"][0]["reachable"] is False


def test_readyz_endpoint_security_headers_and_port_collision_preflight() -> None:
    from rproxy_sentinel.cli import run_preflight_check

    async def run() -> None:
        cfg = ProxyConfig(
            listen_host="127.0.0.1",
            listen_port=0,
            metrics_host="127.0.0.1",
            metrics_port=0,
            redact_public_ips=True,
            health_check=HealthCheckConfig(enabled=False),
            backends=[BackendConfig(host="93.184.216.34", port=443)],
        )
        proxy = AsyncTCPReverseProxy(cfg)
        try:
            await proxy.start()
            assert proxy.metrics_port is not None
            base_url = f"http://127.0.0.1:{proxy.metrics_port}"

            # Healthy backend -> /readyz returns 200 with hardening headers
            def _fetch_headers_and_body(url: str):
                try:
                    with urllib.request.urlopen(url, timeout=3.0) as resp:
                        return resp.status, dict(resp.headers), json.loads(resp.read().decode("utf-8"))
                except urllib.error.HTTPError as exc:
                    return exc.code, dict(exc.headers), json.loads(exc.read().decode("utf-8"))

            st_ok, hdrs, body_ok = await asyncio.to_thread(_fetch_headers_and_body, f"{base_url}/readyz")
            assert st_ok == 200
            assert body_ok["ready"] is True
            assert hdrs.get("X-Content-Type-Options") == "nosniff"
            assert hdrs.get("X-Frame-Options") == "DENY"
            assert hdrs.get("Cache-Control") == "no-store"
            assert hdrs.get("Referrer-Policy") == "no-referrer"

            # Plain-text /prometheus works cleanly via fetch_status() with [REDACTED-IP]
            prom_cli = await asyncio.to_thread(fetch_status, f"{base_url}/prometheus")
            assert "rproxy_active_connections" in prom_cli
            assert "93.184.216.34" not in prom_cli

            # Mark all backends unhealthy -> /readyz must flip to 503
            proxy.metrics.backends[0].healthy = False
            st_down, _, body_down = await asyncio.to_thread(_fetch_headers_and_body, f"{base_url}/readyz")
            assert st_down == 503
            assert body_down["ready"] is False
        finally:
            await proxy.stop()

    asyncio.run(run())

    # Preflight bind collision detection
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as occupied, socket.socket(
        socket.AF_INET, socket.SOCK_STREAM
    ) as target:
        occupied.bind(("127.0.0.1", 0))
        occupied.listen(1)
        busy_port = int(occupied.getsockname()[1])

        target.bind(("127.0.0.1", 0))
        target.listen(1)
        backend_port = int(target.getsockname()[1])

        busy_cfg = ProxyConfig(
            listen_host="127.0.0.1",
            listen_port=busy_port,
            metrics_host="127.0.0.1",
            metrics_port=0,
            backends=[BackendConfig(host="127.0.0.1", port=backend_port)],
        )
        rep, ok = run_preflight_check(busy_cfg, probe=True)
        assert ok is True
        assert rep["listen_port_available"] is False
        assert rep["metrics_port_available"] is True

    # Preflight passive banner sniffing with [REDACTED-IP] + HealthChecker latency recording
    import threading
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv_sock:
        srv_sock.bind(("127.0.0.1", 0))
        srv_sock.listen(2)
        srv_port = int(srv_sock.getsockname()[1])

        def _banner_srv() -> None:
            for _ in range(2):
                try:
                    conn, _ = srv_sock.accept()
                    with conn:
                        conn.sendall(b"220 198.51.100.7 ESMTP Postfix\r\n")
                except OSError:
                    break

        t = threading.Thread(target=_banner_srv, daemon=True)
        t.start()

        banner_cfg = ProxyConfig(
            listen_host="127.0.0.1",
            listen_port=0,
            metrics_host="127.0.0.1",
            metrics_port=0,
            backends=[BackendConfig(host="127.0.0.1", port=srv_port)],
        )
        rep2, ok2 = run_preflight_check(banner_cfg, probe=True)
        assert ok2 is True
        banner_out = rep2["backends"][0]["banner"]
        assert "Postfix" in banner_out
        assert "198.51.100.7" not in banner_out
        assert REDACTED_IP in banner_out

        # HealthChecker probe records connect latency telemetry immediately
        from rproxy_sentinel.health import HealthChecker
        from rproxy_sentinel.metrics import MetricsCollector

        mc = MetricsCollector.from_configs(
            banner_cfg.backends,
            banner_cfg.circuit_breaker,
            banner_cfg.strategy,
            banner_cfg.listen_host,
            banner_cfg.listen_port,
            redact_public_ips=True,
        )
        # HealthChecker constructed outside event loop works on Python 3.9 and records latency
        hc = HealthChecker(mc.backends, banner_cfg.health_check, redact_public_ips=True)
        asyncio.run(hc.probe_once())
        lat = mc.backends[0].connect_latency_summary()
        assert lat["avg_ms"] is not None and lat["avg_ms"] >= 0.0


def test_client_acl_per_ip_cap_and_zero_byte_upstream_rst_circuit_breaker() -> None:
    import struct
    from rproxy_sentinel.circuit_breaker import CircuitState
    from rproxy_sentinel.config import CircuitBreakerConfig

    async def run() -> None:
        # 1. Echo upstream server
        async def handle_echo(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            try:
                while True:
                    chunk = await reader.read(1024)
                    if not chunk:
                        break
                    writer.write(chunk)
                    await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()

        echo_srv = await asyncio.start_server(handle_echo, "127.0.0.1", 0)
        echo_port = int(echo_srv.sockets[0].getsockname()[1])

        # Part A: ACL denies 127.0.0.1 when restricted to 10.0.0.0/8
        denied_cfg = ProxyConfig(
            listen_host="127.0.0.1",
            listen_port=0,
            metrics_host="127.0.0.1",
            metrics_port=0,
            allowed_client_cidrs=("10.0.0.0/8",),
            health_check=HealthCheckConfig(enabled=False),
            backends=[BackendConfig(host="127.0.0.1", port=echo_port)],
        )
        denied_proxy = AsyncTCPReverseProxy(denied_cfg)
        await denied_proxy.start()
        try:
            r, w = await asyncio.open_connection("127.0.0.1", denied_proxy.listen_port)
            eof_data = await asyncio.wait_for(r.read(64), timeout=2.0)
            assert eof_data == b""
            w.close()
            await w.wait_closed()
            await asyncio.sleep(0.05)
            snap = denied_proxy.metrics.snapshot()
            assert snap["total_rejected"] >= 1
            assert snap["total_connections"] == 0
            prom = denied_proxy.metrics.to_prometheus()
            assert f"rproxy_rejected_connections {snap['total_rejected']}" in prom
        finally:
            await denied_proxy.stop()

        # Part B: Per-IP cap allows 1 concurrent loopback client, blocks 2nd, releases after close
        cap_cfg = ProxyConfig(
            listen_host="127.0.0.1",
            listen_port=0,
            metrics_host="127.0.0.1",
            metrics_port=None,
            max_connections_per_ip=1,
            allowed_client_cidrs=("127.0.0.0/8",),
            health_check=HealthCheckConfig(enabled=False),
            backends=[BackendConfig(host="127.0.0.1", port=echo_port)],
        )
        cap_proxy = AsyncTCPReverseProxy(cap_cfg)
        await cap_proxy.start()
        try:
            r1, w1 = await asyncio.open_connection("127.0.0.1", cap_proxy.listen_port)
            w1.write(b"ping")
            await w1.drain()
            assert await asyncio.wait_for(r1.readexactly(4), timeout=2.0) == b"ping"

            # Second simultaneous connection from same loopback IP must be rejected
            r2, w2 = await asyncio.open_connection("127.0.0.1", cap_proxy.listen_port)
            assert await asyncio.wait_for(r2.read(64), timeout=2.0) == b""
            w2.close()
            await w2.wait_closed()
            assert cap_proxy.metrics.total_rejected >= 1

            # Close first -> slot released -> third succeeds cleanly
            w1.close()
            await w1.wait_closed()
            await asyncio.sleep(0.05)
            r3, w3 = await asyncio.open_connection("127.0.0.1", cap_proxy.listen_port)
            w3.write(b"pong")
            await w3.drain()
            assert await asyncio.wait_for(r3.readexactly(4), timeout=2.0) == b"pong"
            w3.close()
            await w3.wait_closed()
        finally:
            await cap_proxy.stop()
            echo_srv.close()
            await echo_srv.wait_closed()

        # Part C: Zero-byte upstream RST during relay trips CircuitBreaker to OPEN
        import threading as _threading

        rst_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        rst_sock.bind(("127.0.0.1", 0))
        rst_sock.listen(4)
        rst_port = int(rst_sock.getsockname()[1])

        def _rst_worker() -> None:
            while True:
                try:
                    conn, _ = rst_sock.accept()
                    conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                    conn.close()
                except OSError:
                    break

        rst_thread = _threading.Thread(target=_rst_worker, daemon=True)
        rst_thread.start()
        rst_cfg = ProxyConfig(
            listen_host="127.0.0.1",
            listen_port=0,
            metrics_host="127.0.0.1",
            metrics_port=None,
            health_check=HealthCheckConfig(enabled=False),
            circuit_breaker=CircuitBreakerConfig(failure_threshold=1, recovery_timeout=30.0),
            backends=[BackendConfig(host="127.0.0.1", port=rst_port)],
        )
        rst_proxy = AsyncTCPReverseProxy(rst_cfg)
        await rst_proxy.start()
        try:
            rc, wc = await asyncio.open_connection("127.0.0.1", rst_proxy.listen_port)
            wc.write(b"hello")
            await wc.drain()
            try:
                await asyncio.wait_for(rc.read(64), timeout=2.0)
            except (ConnectionResetError, OSError):
                pass
            wc.close()
            await asyncio.sleep(0.15)
            assert rst_proxy.metrics.backends[0].total_failures >= 1
            assert rst_proxy.metrics.backends[0].circuit_breaker.state is CircuitState.OPEN
        finally:
            await rst_proxy.stop()
            rst_sock.close()
            rst_thread.join(timeout=1.0)

    asyncio.run(run())


def test_dashboard_obsidian_hud_playwright_desktop_and_mobile() -> None:
    """Verify Obsidian /dashboard HUD renders cleanly with zero console errors or overflow."""
    sync_playwright = pytest.importorskip("playwright.sync_api").sync_playwright
    import threading

    cfg = ProxyConfig(
        listen_host="127.0.0.1",
        listen_port=0,
        metrics_host="127.0.0.1",
        metrics_port=0,
        redact_public_ips=True,
        health_check=HealthCheckConfig(enabled=False),
        backends=[
            BackendConfig(host="127.0.0.1", port=9001, name="primary-local"),
            BackendConfig(host="93.184.216.34", port=443, name="public-node"),
        ],
    )

    started = threading.Event()
    stop_signal: list[tuple[asyncio.AbstractEventLoop, asyncio.Event]] = []
    port_holder: list[int] = []

    def _run_bg() -> None:
        async def _runner() -> None:
            proxy = AsyncTCPReverseProxy(cfg)
            ev = asyncio.Event()
            await proxy.start()
            assert proxy.metrics_port is not None
            port_holder.append(proxy.metrics_port)
            stop_signal.append((asyncio.get_running_loop(), ev))
            started.set()
            try:
                await ev.wait()
            finally:
                await proxy.stop()

        asyncio.run(_runner())

    bg = threading.Thread(target=_run_bg, daemon=True)
    bg.start()
    assert started.wait(timeout=4.0)
    m_port = port_holder[0]
    console_errors: list[str] = []
    page_errors: list[str] = []
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            for vw in ({"width": 1280, "height": 900}, {"width": 390, "height": 844}):
                page = browser.new_page(viewport=vw)
                page.on("console", lambda m: console_errors.append(m.text) if m.type == "error" else None)
                page.on("pageerror", lambda err: page_errors.append(str(err)))
                page.goto(f"http://127.0.0.1:{m_port}/dashboard", wait_until="networkidle")
                page.wait_for_selector("#backendsBody tr", timeout=4000)
                body_txt = page.inner_text("body")
                assert "primary-local" in body_txt
                assert "93.184.216.34" not in body_txt
                assert REDACTED_IP in body_txt
                assert page.evaluate("document.documentElement.scrollWidth > window.innerWidth") is False
                page.close()
            browser.close()
        assert not console_errors
        assert not page_errors
    finally:
        if stop_signal:
            lp, ev = stop_signal[0]
            lp.call_soon_threadsafe(ev.set)
        bg.join(timeout=4.0)


def test_fetch_status_blocks_ssrf_schemes_imds_userinfo_crlf_and_dns_rebinding(monkeypatch) -> None:
    from http.server import BaseHTTPRequestHandler, HTTPServer
    import threading

    for unsafe in (
        "file:///C:/Windows/win.ini",
        "ftp://127.0.0.1/data",
        "http://user:pass@127.0.0.1:9100/status",
        "http://127.0.0.1:9100/status%0d%0aInjected:1",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::ffff:169.254.169.254]/latest/meta-data/",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "http://100.100.100.200/latest/meta-data/",
        "http://metadata.goog/computeMetadata/v1/",
        "http://host.internal/metrics",
    ):
        with pytest.raises(ValueError):
            fetch_status(unsafe, timeout=1.0)

    # DNS rebinding attempt resolving public hostname to AWS IMDS 169.254.169.254
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, port, *a, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port))],
    )
    with pytest.raises(ValueError, match="metadata"):
        fetch_status("http://rebind.example.org:9100/status", timeout=1.0)
    monkeypatch.undo()

    # HTTP 302 redirect targeting cloud IMDS must be rejected before following
    class _RedirectHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
            self.end_headers()

        def log_message(self, format: str, *args) -> None:
            return

    srv = HTTPServer(("127.0.0.1", 0), _RedirectHandler)
    t = threading.Thread(target=srv.handle_request, daemon=True)
    t.start()
    try:
        with pytest.raises(ValueError, match="Blocked"):
            fetch_status(f"http://127.0.0.1:{srv.server_address[1]}/status", timeout=2.0)
    finally:
        t.join(timeout=2.0)
        srv.server_close()

    # CLI --status mode returns non-zero cleanly for blocked scheme
    rc = main(["--status", "--metrics-url", "file:///C:/Windows/win.ini"])
    assert rc == 1


def test_telemetry_security_headers_204_malformed_target_and_per_ip_cancel_cleanup() -> None:
    async def run() -> None:
        cfg = ProxyConfig(
            listen_host="127.0.0.1",
            listen_port=0,
            metrics_host="127.0.0.1",
            metrics_port=0,
            max_connections_per_ip=1,
            health_check=HealthCheckConfig(enabled=False),
            backends=[BackendConfig(host="127.0.0.1", port=9001)],
        )
        proxy = AsyncTCPReverseProxy(cfg)
        await proxy.start()
        try:
            assert proxy.metrics_port is not None

            # 1) Verify security headers on /health and RFC 9110 204 without Content-Length
            def _raw_http(raw_req: bytes) -> str:
                with socket.create_connection(("127.0.0.1", proxy.metrics_port or 0), timeout=3.0) as sock:
                    sock.sendall(raw_req)
                    chunks = []
                    while True:
                        data = sock.recv(4096)
                        if not data:
                            break
                        chunks.append(data)
                return b"".join(chunks).decode("latin-1")

            health_raw = await asyncio.to_thread(_raw_http, b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            assert "HTTP/1.1 200 OK" in health_raw
            assert "Cross-Origin-Resource-Policy: same-origin" in health_raw
            assert "X-Permitted-Cross-Domain-Policies: none" in health_raw

            fav_raw = await asyncio.to_thread(_raw_http, b"GET /favicon.ico HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            assert "HTTP/1.1 204 No Content" in fav_raw
            assert "Content-Length:" not in fav_raw

            bad_raw = await asyncio.to_thread(_raw_http, b"GET http://[::1/bad HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            assert "HTTP/1.1 400 Bad Request" in bad_raw
            assert "Malformed request target" in bad_raw

            # 2) Verify immediate cancellation after _on_client_connected still frees _active_per_ip
            class _FakeWriter:
                def get_extra_info(self, key: str):
                    return ("203.0.113.10", 54321) if key == "peername" else None

                def is_closing(self) -> bool:
                    return False

                def close(self) -> None:
                    return None

                async def wait_closed(self) -> None:
                    return None

            proxy._on_client_connected(asyncio.StreamReader(), _FakeWriter())  # type: ignore[arg-type]
            assert proxy._active_per_ip.get("203.0.113.10") == 1
            for task in list(proxy._active_tasks):
                task.cancel()
            await asyncio.gather(*list(proxy._active_tasks), return_exceptions=True)
            assert "203.0.113.10" not in proxy._active_per_ip
            assert proxy.metrics.active_connections == 0
        finally:
            await proxy.stop()

    asyncio.run(run())


def test_cycle225_cli_preserves_cidrs_max_conns_ssrf_suffixes_backend_validation_and_redaction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import math
    import urllib.request
    from rproxy_sentinel import cli, config, redaction

    cfg_path = tmp_path / "proxy.json"
    cfg_path.write_text(
        json.dumps(
            {
                "listen_host": "127.0.0.1",
                "listen_port": 0,
                "backends": ["127.0.0.1:9001"],
                "max_connections": 42,
                "max_connections_per_ip": 5,
                "allowed_client_cidrs": ["127.0.0.1/32", "10.0.0.0/8"],
            }
        ),
        encoding="utf-8",
    )
    args = cli.build_parser().parse_args(["--config", str(cfg_path), "--listen-port", "18099"])
    loaded_cfg = cli.build_config_from_args(args)
    assert loaded_cfg.listen_port == 18099
    assert loaded_cfg.max_connections == 42
    assert loaded_cfg.max_connections_per_ip == 5
    assert loaded_cfg.allowed_client_cidrs == ("127.0.0.1/32", "10.0.0.0/8")

    for blocked in (
        "http://service.onion/status",
        "http://metrics.localdomain/status",
        "http://gw.home.arpa/status",
        "http://[::bad/status",
    ):
        with pytest.raises(ValueError):
            cli._validate_metrics_url(blocked)

    seen_handlers = []
    seen_timeouts = []
    seen_read_sizes = []

    class _FakeResponse:
        def __enter__(self):
            return self

        def __exit__(self, exc_type, exc, tb):
            return False

        def read(self, n: int = -1) -> bytes:
            seen_read_sizes.append(n)
            return b'{"status": "ok"}'

    class _FakeOpener:
        def open(self, req, timeout=None):
            seen_timeouts.append(timeout)
            return _FakeResponse()

    def _fake_build_opener(*handlers):
        seen_handlers.extend(handlers)
        return _FakeOpener()

    monkeypatch.setattr(urllib.request, "build_opener", _fake_build_opener)
    payload = cli.fetch_status("http://127.0.0.1:9100/status", timeout=float("nan"))
    assert json.loads(payload) == {"status": "ok"}
    assert any(isinstance(h, urllib.request.HTTPSHandler) for h in seen_handlers)
    assert len(seen_timeouts) == 1
    assert not math.isnan(seen_timeouts[0]) and 0.2 <= seen_timeouts[0] <= 30.0
    assert seen_read_sizes == [1_048_577]

    for bad_host in ("http://127.0.0.1", "user@127.0.0.1", "127.0.0.1\x00bad", "127.0.0.1\r\nbad"):
        with pytest.raises(ValueError):
            config.BackendConfig(host=bad_host, port=8080)

    with pytest.raises(ValueError):
        config.CircuitBreakerConfig(failure_threshold=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        config.HealthCheckConfig(unhealthy_threshold=True)  # type: ignore[arg-type]

    bad_bool_cfg = tmp_path / "bad_bool.json"
    bad_bool_cfg.write_text(
        json.dumps(
            {
                "listen_host": "127.0.0.1",
                "listen_port": 0,
                "backends": ["127.0.0.1:9001"],
                "buffer_size": True,
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError):
        config.load_config(bad_bool_cfg)

    redacted = redaction.redact_text(
        r"tok1=AQ.Abcdef123456 tok2=SG.Abcdef123456 win=C:\Users\Abdelrahman;ok nix=/home/abdelrahman;ok"
    )
    assert "AQ.Abcdef123456" not in redacted
    assert "SG.Abcdef123456" not in redacted
    assert r"C:\Users\[REDACTED-USER];ok" in redacted
    assert "/home/[REDACTED-USER];ok" in redacted


def test_cycle250_prometheus_label_injection_bom_cfg_ipv4_oid_redaction_and_utf8_json(tmp_path: Path) -> None:
    from rproxy_sentinel import cli, config, metrics, redaction

    # 1. Dotted public IP filenames masked while 5-octet OIDs preserved, --private-key, ] boundary, hf_ underscore
    raw = "proxy_203.0.113.5.log oid=1.2.3.4.5 --private-key pk55 [secret=s22] hf_tok_12345678"
    cleaned = redaction.redact_text(raw)
    assert "203.0.113.5" not in cleaned
    assert "proxy_[REDACTED-IP].log" in cleaned
    assert "1.2.3.4.5" in cleaned
    assert "pk55" not in cleaned and "s22" not in cleaned
    assert "[secret=[REDACTED]]" in cleaned
    assert "hf_tok_12345678" not in cleaned

    # 2. BackendConfig blocks whitespace in host + load_config supports UTF-8 BOM + Arabic backend label
    with pytest.raises(ValueError, match="control characters"):
        config.BackendConfig(host="127.0.0.1 bad", port=8080)

    bom_cfg_file = tmp_path / "bom_proxy.json"
    bom_cfg_file.write_bytes(
        json.dumps(
            {"backends": [{"host": "127.0.0.1", "port": 9001, "name": "خادم\n# HELP forged"}]},
            ensure_ascii=False,
        ).encode("utf-8-sig")
    )
    loaded = config.load_config(bom_cfg_file)
    assert loaded.backends[0].label == "خادم\n# HELP forged"

    # 3. Prometheus exporter escapes newline injection inside backend labels
    collector = metrics.MetricsCollector.from_configs(
        loaded.backends,
        loaded.circuit_breaker,
        loaded.strategy,
        loaded.listen_host,
        loaded.listen_port,
        loaded.redact_public_ips,
    )
    prom = collector.to_prometheus()
    assert "\n# HELP forged" not in prom
    assert "\\n# HELP forged" in prom

    # 4. Telemetry URL validator handles invalid port cleanly
    with pytest.raises(ValueError, match="Malformed telemetry port"):
        cli._validate_metrics_url("http://example.org:99999/metrics")


def test_cycle267_json_redaction_alt_ipv4_telemetry_ssrf_port_and_cp1252_arabic_cli(tmp_path: Path) -> None:
    """Verify Cycle #267 JSON privacy boundaries, alt-IPv4/IP-port telemetry SSRF checks, cp1252 CLI safety, and missing-key config ValueError."""
    import io
    from rproxy_sentinel import cli, config, redaction

    # 1. Privacy brace/quote idempotency + short dotted SG. key
    raw_json = (
        '{"Authorization": "Bearer secret_tok_99", "sg": "SG.PrefixToken123456.s4", '
        '"win": "C:\\Users\\Abdelrahman", "nix": "/home/abdelrahman"}'
    )
    cleaned = redaction.redact_text(raw_json)
    assert redaction.redact_text(cleaned) == cleaned
    for leak in ("secret_tok_99", "PrefixToken123456", ".s4", "Abdelrahman", "abdelrahman"):
        assert leak not in cleaned
    assert '"Bearer [REDACTED]"' in cleaned
    assert '"/home/[REDACTED-USER]"' in cleaned

    # 2. Telemetry URL validator blocks hex/dword/octal IMDS, unspecified, multicast, AND malformed ports on IP/localhost
    for bad_host in ("0xa9fea9fe", "2852039166", "0251.0376.0251.0376", "0x00000000", "224.0.0.1"):
        with pytest.raises(ValueError, match="Blocked"):
            cli._validate_metrics_url(f"http://{bad_host}:9100/metrics")
    for bad_local_port in ("http://127.0.0.1:99999/metrics", "http://localhost:99999/metrics"):
        with pytest.raises(ValueError, match="Malformed telemetry port"):
            cli._validate_metrics_url(bad_local_port)

    # 3. _safe_print writes Arabic output to cp1252 stream without UnicodeEncodeError
    raw_buf = io.BytesIO()
    cp_stream = io.TextIOWrapper(raw_buf, encoding="cp1252")
    cli._safe_print("خادم OK", stream=cp_stream)
    cp_stream.flush()
    assert b"OK" in raw_buf.getvalue()

    # 4. Missing backend host key raises ValueError (exit code 2 cleanly) & bool timeout rejected
    missing_host_cfg = tmp_path / "missing_host.json"
    missing_host_cfg.write_text(json.dumps({"backends": [{"port": 9001}]}), encoding="utf-8")
    with pytest.raises(ValueError, match="must contain 'host'"):
        config.load_config(missing_host_cfg)
    assert cli.main(["--config", str(missing_host_cfg)]) == 2
    with pytest.raises(ValueError, match="connect_timeout"):
        config.ProxyConfig(backends=[config.BackendConfig("127.0.0.1", 9001)], connect_timeout=True)  # type: ignore[arg-type]


def test_cycle281_paren_privacy_sg_precision_host_whitespace_and_latency_finiteness() -> None:
    """Verify Cycle #281 parenthesis/SG. redaction, bind-host & telemetry whitespace guards, and NaN/Inf latency immunity."""
    from rproxy_sentinel import cli, config, metrics, redaction

    sample = (
        r"(token=parenSec) (C:\Users\abdelrahman) (/home/abdelrahman) "
        "sg1=SG.abc1234567.xyz1234567890 sg2=SG.PrefixToken123456.s4 sg3=SG.Abcdef123456."
    )
    once = redaction.redact_text(sample)
    assert "(token=[REDACTED])" in once
    assert r"(C:\Users\[REDACTED-USER])" in once
    assert "(/home/[REDACTED-USER])" in once
    for leaked in ("parenSec", "abdelrahman", "abc1234567", "PrefixToken123456", "Abcdef123456"):
        assert leaked not in once
    assert once.endswith("[REDACTED].")
    assert redaction.redact_text(once) == once

    with pytest.raises(ValueError, match="whitespace"):
        cli._validate_metrics_url("http://bad host.example:9100/metrics")
    with pytest.raises(ValueError, match="listen_host"):
        config.ProxyConfig(backends=[config.BackendConfig("127.0.0.1", 9001)], listen_host="127.0.0.1 bad")
    with pytest.raises(ValueError, match="listen_host"):
        config.ProxyConfig(backends=[config.BackendConfig("127.0.0.1", 9001)], listen_host="127.0.0.1\r\n")
    with pytest.raises(ValueError, match="metrics_host"):
        config.ProxyConfig(backends=[config.BackendConfig("127.0.0.1", 9001)], metrics_host="127.0.0.1\r\n")
    with pytest.raises(ValueError, match="metrics_host"):
        config.ProxyConfig(backends=[config.BackendConfig("127.0.0.1", 9001)], metrics_host="127.0.0.1 bad")

    st = metrics.BackendState(index=0, config=config.BackendConfig("127.0.0.1", 9001), circuit_breaker=metrics.CircuitBreaker())
    st.record_connect_latency(float("nan"))
    st.record_connect_latency(float("inf"))
    st.record_connect_latency(True)  # type: ignore[arg-type]
    st.record_connect_latency(12.5)
    summary = st.connect_latency_summary()
    assert summary == {"avg_ms": 12.5, "p50_ms": 12.5, "p95_ms": 12.5, "max_ms": 12.5}


def test_cycle303_query_at_preserved_telemetry_tabs_backend_spec_ctl_and_http_ctl() -> None:
    """Verify Cycle #303 query-@ URL preservation, env KV redaction, tab/%09 SSRF guards, finite probe timeout, and control-char rejection."""
    from rproxy_sentinel import cli, config, redaction

    url_with_email = "https://example.com/hook?email=ops@corp.org&x_api_key=tok123&db_password=pw456"
    scrubbed = redaction.redact_text(url_with_email)
    assert "email=ops@corp.org" in scrubbed
    assert "tok123" not in scrubbed
    assert "pw456" not in scrubbed

    url_with_cred = redaction.redact_text("https://admin:s3cr3t@example.com/hook?a=1")
    assert "https://[REDACTED]@example.com/hook?a=1" == url_with_cred

    for bad_url in (
        "http://127.0.0.1:9100/metrics\t",
        "\nhttp://127.0.0.1:9100/metrics",
        "http://127.0.0.1:9100/metrics%09",
    ):
        with pytest.raises(ValueError, match="Control characters"):
            cli._validate_metrics_url(bad_url)

    for bad_spec in ("127.0.0.1:9001\n", "\t127.0.0.1:9001"):
        with pytest.raises(ValueError, match="control characters"):
            config.parse_backend_spec(bad_spec)
    with pytest.raises(ValueError, match="control characters"):
        config.BackendConfig(host=" 127.0.0.1\t", port=9001)

    closed_port = _reserve_ephemeral_port()
    probe_res = cli._probe_backend_tcp(
        config.BackendConfig("127.0.0.1", closed_port),
        timeout=float("nan"),
        redact_public_ips=True,
    )
    assert probe_res["reachable"] is False

    async def check_ctl_target() -> None:
        cfg = ProxyConfig(
            listen_host="127.0.0.1",
            listen_port=0,
            metrics_host="127.0.0.1",
            metrics_port=0,
            health_check=HealthCheckConfig(enabled=False),
            backends=[BackendConfig(host="127.0.0.1", port=closed_port)],
        )
        proxy = AsyncTCPReverseProxy(cfg)
        try:
            await proxy.start()
            assert proxy.metrics_port is not None
            reader, writer = await asyncio.open_connection("127.0.0.1", proxy.metrics_port)
            writer.write(b"GET /metrics\x07bad HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            await writer.drain()
            raw = await asyncio.wait_for(reader.read(4096), timeout=3.0)
            writer.close()
            await writer.wait_closed()
            assert b"400 Bad Request" in raw
            assert b"Malformed request target" in raw
        finally:
            await proxy.stop()

    asyncio.run(check_ctl_target())


def test_cycle324_config_symlink_delimiters_metrics_nan_telemetry_origin_and_timeout_bool(
    tmp_path: Path, monkeypatch
) -> None:
    """Verify Cycle #324 config symlink/size guards, host delimiters, metrics NaN/bool safety, and telemetry origin checks."""
    import os
    from types import SimpleNamespace
    from rproxy_sentinel import cli, config, metrics, telemetry

    # 1. Host delimiter injection & non-bool redact_public_ips rejected
    for bad_host in ("127.0.0.1/evil", "127.0.0.1?a=1", "127.0.0.1#frag"):
        with pytest.raises(ValueError, match="delimiters"):
            config.BackendConfig(host=bad_host, port=9001)
        with pytest.raises(ValueError, match="delimiters"):
            config.ProxyConfig(backends=[config.BackendConfig("127.0.0.1", 9001)], listen_host=bad_host)
        with pytest.raises(ValueError, match="delimiters"):
            config.ProxyConfig(backends=[config.BackendConfig("127.0.0.1", 9001)], metrics_host=bad_host)

    with pytest.raises(ValueError, match="redact_public_ips"):
        config.ProxyConfig(backends=[config.BackendConfig("127.0.0.1", 9001)], redact_public_ips="false")  # type: ignore[arg-type]

    # 2. load_config rejects control chars, symlinks/NTFS reparse points, and oversized (>10 MiB) files
    with pytest.raises(ValueError, match="control characters"):
        config.load_config("bad\x00cfg.json")
    assert cli.main(["--config", "bad\x01cfg.json"]) == 2

    cfg_file = tmp_path / "proxy.json"
    cfg_file.write_text(json.dumps({"backends": ["127.0.0.1:9001"]}), encoding="utf-8")
    real_islink = os.path.islink
    monkeypatch.setattr("os.path.islink", lambda p: Path(p) == cfg_file or real_islink(p))
    with pytest.raises(ValueError, match="symlink/reparse"):
        config.load_config(cfg_file)
    assert cli.main(["--config", str(cfg_file)]) == 2
    monkeypatch.undo()

    real_lstat = os.lstat
    monkeypatch.setattr(
        "os.lstat",
        lambda p: SimpleNamespace(st_mode=0, st_file_attributes=0x400, st_reparse_tag=0xA0000003)
        if Path(p) == cfg_file
        else real_lstat(p),
    )
    with pytest.raises(ValueError, match="symlink/reparse"):
        config.load_config(cfg_file)
    monkeypatch.undo()

    monkeypatch.setattr(
        Path,
        "stat",
        lambda self, _orig=Path.stat: SimpleNamespace(st_size=config._MAX_CONFIG_BYTES + 1)
        if self == cfg_file
        else _orig(self),
    )
    with pytest.raises(ValueError, match="maximum allowed size"):
        config.load_config(cfg_file)
    monkeypatch.undo()

    # 3. FixedWindowRateTracker and BackendState reject bool / NaN / Inf timestamps
    with pytest.raises(ValueError, match="bucket_seconds"):
        metrics.FixedWindowRateTracker(bucket_seconds=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="bucket_seconds"):
        metrics.FixedWindowRateTracker(bucket_seconds=float("nan"))
    with pytest.raises(ValueError, match="bucket_count"):
        metrics.FixedWindowRateTracker(bucket_count=True)  # type: ignore[arg-type]

    tracker = metrics.FixedWindowRateTracker()
    for bad_now in (True, float("nan"), float("inf")):
        with pytest.raises(ValueError):
            tracker.record_error(now=bad_now)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            tracker.stats(now=bad_now)  # type: ignore[arg-type]

    bs = metrics.BackendState(
        index=0,
        config=config.BackendConfig("127.0.0.1", 9001),
        circuit_breaker=metrics.CircuitBreaker(),
        health_check_interval_seconds=5.0,
    )
    bs.last_checked_monotonic = 10.0
    with pytest.raises(ValueError, match="finite"):
        bs.check_age_seconds(now=float("nan"))
    with pytest.raises(ValueError, match="max_stale_seconds"):
        bs.is_stale(max_stale_seconds=True, now=12.0)  # type: ignore[arg-type]

    # 4. TelemetryServer init validation, symlink dashboard fallback, non-origin target rejection, and fetch_status bool timeout
    mc = metrics.MetricsCollector.from_configs(
        [config.BackendConfig("127.0.0.1", 9001)],
        config.CircuitBreakerConfig(),
        "round_robin",
        "127.0.0.1",
        0,
    )
    with pytest.raises(ValueError, match="port"):
        telemetry.TelemetryServer(mc, host="127.0.0.1", port=True)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="Telemetry host"):
        telemetry.TelemetryServer(mc, host="127.0.0.1/bad", port=9100)

    with pytest.raises(ValueError, match="must be a string"):
        cli._validate_metrics_url(123)  # type: ignore[arg-type]

    monkeypatch.setattr(telemetry, "is_symlink_or_reparse", lambda p: True)
    fallback_html = telemetry._load_dashboard_html()
    assert "RProxy Sentinel Telemetry HUD" in fallback_html
    monkeypatch.undo()

    closed_port = _reserve_ephemeral_port()

    async def verify_non_origin_and_bool_timeout() -> None:
        cfg = ProxyConfig(
            listen_host="127.0.0.1",
            listen_port=0,
            metrics_host="127.0.0.1",
            metrics_port=0,
            health_check=HealthCheckConfig(enabled=False),
            backends=[BackendConfig(host="127.0.0.1", port=closed_port)],
        )
        proxy = AsyncTCPReverseProxy(cfg)
        try:
            await proxy.start()
            assert proxy.metrics_port is not None
            reader, writer = await asyncio.open_connection("127.0.0.1", proxy.metrics_port)
            writer.write(b"GET http://evil.example/metrics HTTP/1.1\r\nHost: evil.example\r\n\r\n")
            await writer.drain()
            raw = await asyncio.wait_for(reader.read(4096), timeout=3.0)
            writer.close()
            await writer.wait_closed()
            assert b"400 Bad Request" in raw
            assert b"Malformed request target" in raw

            status_raw = await asyncio.to_thread(
                cli.fetch_status,
                f"http://127.0.0.1:{proxy.metrics_port}/health",
                False,
            )
            status_obj = json.loads(status_raw)
            assert "status" in status_obj
        finally:
            await proxy.stop()

    asyncio.run(verify_non_origin_and_bool_timeout())


def test_cycle372_imds_local_dns_rebinding_csrf_shutdown_race_and_hud_copy() -> None:
    """Verify Azure/Oracle IMDS + .local SSRF blocking, Host-header DNS rebinding guard, CSRF redaction, shutdown race guard, and HUD copy control."""
    from rproxy_sentinel import cli, redaction

    # 1. Expanded Cloud IMDS & .local SSRF blocking + _is_port_available IPv6 brackets/non-str safety
    for blocked in (
        "http://168.63.129.16/metadata/instance",
        "http://192.0.0.192/opc/v2/instance/",
        "http://metadata.azure.internal/metadata",
        "http://metadata.tencentyun.com/latest/meta-data",
        "http://printer.local/metrics",
    ):
        with pytest.raises(ValueError):
            cli._validate_metrics_url(blocked)

    assert cli._is_port_available(123, 8080) is False  # type: ignore[arg-type]
    free_port = _reserve_ephemeral_port()
    assert cli._is_port_available("127.0.0.1", free_port) is True
    assert isinstance(cli._is_port_available("[::1]", 0), bool)

    # 2. Django/Axios csrftoken / x-xsrf-token scrubbing & format_host non-str guards
    scrubbed = redaction.redact_text("csrftoken=djSecret77 X-XSRF-Token: axSecret88 host=93.184.216.34")
    assert "djSecret77" not in scrubbed
    assert "axSecret88" not in scrubbed
    assert "93.184.216.34" not in scrubbed
    assert REDACTED_IP in scrubbed
    assert redaction.format_host(None) == ""  # type: ignore[arg-type]
    assert redaction.format_host(12345) == "12345"  # type: ignore[arg-type]
    assert redaction.format_host("8.8.8.8") == REDACTED_IP

    # 3. TelemetryServer Host-header DNS rebinding defense, proxy shutdown race guard & /dashboard copy button
    async def run_http_and_proxy_checks() -> None:
        cfg = ProxyConfig(
            listen_host="127.0.0.1",
            listen_port=0,
            metrics_host="127.0.0.1",
            metrics_port=0,
            health_check=HealthCheckConfig(enabled=False),
            backends=[BackendConfig(host="127.0.0.1", port=free_port)],
        )
        proxy = AsyncTCPReverseProxy(cfg)

        # Before start (_running=False), _on_client_connected must reject & close immediately without queueing tasks
        closed_flags = []

        class _MockWriter:
            def get_extra_info(self, key: str):
                return ("127.0.0.1", 55555) if key == "peername" else None

            def close(self) -> None:
                closed_flags.append(True)

        proxy._on_client_connected(asyncio.StreamReader(), _MockWriter())  # type: ignore[arg-type]
        assert closed_flags == [True]
        assert proxy.active_task_count == 0
        assert proxy.metrics.total_rejected == 1

        await proxy.start()
        try:
            assert proxy.metrics_port is not None

            def _send_raw(raw_req: bytes) -> str:
                with socket.create_connection(("127.0.0.1", proxy.metrics_port or 0), timeout=3.0) as sock:
                    sock.sendall(raw_req)
                    out = []
                    while True:
                        chunk = sock.recv(4096)
                        if not chunk:
                            break
                        out.append(chunk)
                return b"".join(out).decode("latin-1")

            for bad_host_req in (
                b"GET /metrics HTTP/1.1\r\nHost: evil.example:9100\r\n\r\n",
                b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nHost: localhost\r\n\r\n",
                b"GET /health HTTP/1.1\r\nHost: user:pass@127.0.0.1\r\n\r\n",
            ):
                resp = await asyncio.to_thread(_send_raw, bad_host_req)
                assert "403 Forbidden" in resp
                assert "Untrusted Host header" in resp

            for ok_host_req in (
                b"GET /health HTTP/1.1\r\nHost: localhost:9100\r\n\r\n",
                b"GET /health HTTP/1.1\r\nHost: [::1]:9100\r\n\r\n",
            ):
                resp_ok = await asyncio.to_thread(_send_raw, ok_host_req)
                assert "200 OK" in resp_ok

            dash_resp = await asyncio.to_thread(
                _send_raw,
                b"GET /dashboard HTTP/1.1\r\nHost: 127.0.0.1:9100\r\n\r\n",
            )
            assert "200 OK" in dash_resp
            assert 'id="copyJsonBtn"' in dash_resp
            assert "copySnapshotJson" in dash_resp
        finally:
            await proxy.stop()

    asyncio.run(run_http_and_proxy_checks())


def test_cycle_495_relay_error_window_port_collision_health_emergency_and_hud_pills(caplog, monkeypatch) -> None:
    import asyncio
    import http.client
    import json
    import logging

    import pytest

    from rproxy_sentinel.cli import run_preflight_check
    from rproxy_sentinel.config import BackendConfig, CircuitBreakerConfig, ProxyConfig
    from rproxy_sentinel.proxy import AsyncTCPReverseProxy
    from rproxy_sentinel.telemetry import TelemetryServer, _load_dashboard_html

    # 1. Config _validate_bind_host enforces validation consistently on listen_host & metrics_host
    for bad_kw in (
        {"listen_host": "http://127.0.0.1"},
        {"metrics_host": "127.0.0.1/metrics"},
        {"listen_host": "127.0.0.1\nbad"},
        {"metrics_host": " "},
    ):
        with pytest.raises(ValueError):
            ProxyConfig(backends=[BackendConfig("127.0.0.1", 8081)], **bad_kw)  # type: ignore[arg-type]

    # 2. run_preflight_check detects listener/metrics port collisions (same host and wildcard overlap)
    collide_cfg = ProxyConfig(
        backends=[BackendConfig("127.0.0.1", 8081)],
        listen_host="127.0.0.1",
        listen_port=9100,
        metrics_host="127.0.0.1",
        metrics_port=9100,
    )
    rep_col, ok_col = run_preflight_check(collide_cfg, probe=False)
    assert rep_col["port_collision"] is True
    assert ok_col is False

    wild_cfg = ProxyConfig(
        backends=[BackendConfig("127.0.0.1", 8081)],
        listen_host="0.0.0.0",
        listen_port=9100,
        metrics_host="127.0.0.1",
        metrics_port=9100,
    )
    rep_w, ok_w = run_preflight_check(wild_cfg, probe=False)
    assert rep_w["port_collision"] is True
    assert ok_w is False

    ephemeral_cfg = ProxyConfig(
        backends=[BackendConfig("127.0.0.1", 8081)],
        listen_host="127.0.0.1",
        listen_port=0,
        metrics_host="127.0.0.1",
        metrics_port=0,
    )
    rep_ok, ok_ephem = run_preflight_check(ephemeral_cfg, probe=False)
    assert rep_ok["port_collision"] is False
    assert ok_ephem is True

    # 3. Relay/pipe errors call metrics.record_error() so recent_errors_60s & emergency_mode update on /health
    async def _verify_relay_errors_and_hud() -> None:
        async def _echo_server(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            writer.close()

        backend_srv = await asyncio.start_server(_echo_server, "127.0.0.1", 0)
        b_port = backend_srv.sockets[0].getsockname()[1]

        proxy_cfg = ProxyConfig(
            backends=[BackendConfig("127.0.0.1", b_port, name="b1")],
            listen_host="127.0.0.1",
            listen_port=0,
            metrics_host="127.0.0.1",
            metrics_port=0,
            idle_timeout=5.0,
            circuit_breaker=CircuitBreakerConfig(failure_threshold=100, recovery_timeout=5.0),
        )
        proxy = AsyncTCPReverseProxy(proxy_cfg)
        await proxy.start()
        try:
            async def _boom_pipe(*_a, **_kw) -> None:
                raise OSError("Simulated relay drop to 203.0.113.10")

            proxy._pipe = _boom_pipe  # type: ignore[method-assign]
            for _ in range(10):
                r, w = await asyncio.open_connection("127.0.0.1", proxy.listen_port)
                await asyncio.sleep(0.02)
                w.close()
                try:
                    await w.wait_closed()
                except Exception:
                    pass

            await asyncio.sleep(0.05)
            snap = proxy.metrics.snapshot()
            assert snap["total_errors"] >= 10
            assert snap["recent_window"]["recent_errors"] >= 10
            assert snap["emergency_mode"] is True

            def _get(path: str) -> tuple[int, str]:
                conn = http.client.HTTPConnection("127.0.0.1", proxy.metrics_port, timeout=3.0)
                try:
                    conn.request("GET", path)
                    resp = conn.getresponse()
                    return resp.status, resp.read().decode("utf-8", errors="replace")
                finally:
                    conn.close()

            h_code, h_body = await asyncio.to_thread(_get, "/health")
            assert h_code == 200
            health_json = json.loads(h_body)
            assert health_json["emergency_mode"] is True

            d_code, d_body = await asyncio.to_thread(_get, "/dashboard")
            assert d_code == 200
            assert 'String(state || "").toLowerCase()' in d_body
            assert 'String(b.circuit_state || "").toUpperCase() === "OPEN"' in d_body
        finally:
            await proxy.stop()
            backend_srv.close()
            await backend_srv.wait_closed()

    asyncio.run(_verify_relay_errors_and_hud())

    # 4. _load_dashboard_html fallback debug log redacts Windows user paths & public IPs
    def _raise_stat(_path):
        raise OSError(r"Read failed for C:\Users\abdelrahman\dash.html on 198.51.100.77")

    with caplog.at_level(logging.DEBUG, logger="rproxy_sentinel.telemetry"), monkeypatch.context() as mp:
        mp.setattr("rproxy_sentinel.telemetry.is_symlink_or_reparse", lambda _p: False)
        mp.setattr("rproxy_sentinel.telemetry.has_symlink_or_reparse_ancestor", lambda _p: False)
        mp.setattr("rproxy_sentinel.telemetry.os.lstat", _raise_stat)
        html = _load_dashboard_html()
        assert "RProxy Sentinel Telemetry HUD" in html
    assert "Task exception was never retrieved" not in caplog.text
    assert "abdelrahman" not in caplog.text
    assert "198.51.100.77" not in caplog.text
    assert "[REDACTED-USER]" in caplog.text
    assert "[REDACTED-IP]" in caplog.text


def test_cycle_512_kv_ampersand_dashboard_toctou_and_health_recovery(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify URL query '&' survival after KV redaction, TOCTOU-guarded dashboard loading, and recovered last_error cleanup."""
    import os
    from types import SimpleNamespace
    from rproxy_sentinel.config import BackendConfig, CircuitBreakerConfig, HealthCheckConfig
    from rproxy_sentinel.health import HealthChecker
    from rproxy_sentinel.metrics import MetricsCollector
    from rproxy_sentinel.redaction import redact_text
    from rproxy_sentinel.telemetry import _load_dashboard_html

    # 1. URL query parameters separated by '&' survive KV redaction cleanly
    raw_url = "https://203.0.113.45:9100/metrics?token=topSecret99&next=ok&api_key=keyVal88&format=json"
    redacted_url = redact_text(raw_url, redact=True)
    assert "topSecret99" not in redacted_url
    assert "keyVal88" not in redacted_url
    assert "203.0.113.45" not in redacted_url
    assert "token=[REDACTED]&next=ok" in redacted_url
    assert "api_key=[REDACTED]&format=json" in redacted_url
    assert redact_text(redacted_url, redact=True) == redacted_url

    # 2. _load_dashboard_html enforces read_safe_text_file fstat inode parity (TOCTOU swap triggers fallback HUD)
    real_fstat = os.fstat
    with monkeypatch.context() as mp:
        mp.setattr("rproxy_sentinel.redaction.is_symlink_or_reparse", lambda _p: False)
        mp.setattr("rproxy_sentinel.redaction.has_symlink_or_reparse_ancestor", lambda _p: False)
        mp.setattr("rproxy_sentinel.telemetry.is_symlink_or_reparse", lambda _p: False)
        mp.setattr("rproxy_sentinel.telemetry.has_symlink_or_reparse_ancestor", lambda _p: False)

        def _swapped_fstat(fd: int):
            st = real_fstat(fd)
            return SimpleNamespace(st_mode=st.st_mode, st_size=st.st_size, st_dev=st.st_dev, st_ino=st.st_ino + 1)

        mp.setattr("rproxy_sentinel.redaction.os.fstat", _swapped_fstat)
        fallback_html = _load_dashboard_html()
        assert "RProxy Sentinel Telemetry HUD" in fallback_html
        assert "Obsidian Telemetry HUD" not in fallback_html

    # 3. HealthChecker clears stale backend.last_error upon active health recovery
    async def _verify_health_error_clear() -> None:
        mc = MetricsCollector.from_configs(
            [BackendConfig(host="127.0.0.1", port=1, name="recovering-up")],
            CircuitBreakerConfig(),
            strategy="round_robin",
            listen_host="127.0.0.1",
            listen_port=8080,
            redact_public_ips=True,
            health_check_interval_seconds=1.0,
        )
        hc = HealthChecker(
            mc.backends,
            HealthCheckConfig(
                enabled=True,
                interval_seconds=1.0,
                timeout_seconds=0.2,
                unhealthy_threshold=1,
                healthy_threshold=1,
            ),
            redact_public_ips=True,
        )

        class _DummyWriter:
            def close(self) -> None:
                return None

            async def wait_closed(self) -> None:
                return None

        async def _fail_open(_host: str, _port: int):
            raise OSError("Simulated connect refused from 198.51.100.22")

        with monkeypatch.context() as mp:
            mp.setattr("rproxy_sentinel.health.asyncio.open_connection", _fail_open)
            await hc.probe_once()

        assert mc.backends[0].healthy is False
        assert mc.backends[0].last_error is not None
        assert "198.51.100.22" not in mc.backends[0].last_error

        async def _ok_open(_host: str, _port: int):
            return None, _DummyWriter()

        with monkeypatch.context() as mp:
            mp.setattr("rproxy_sentinel.health.asyncio.open_connection", _ok_open)
            await hc.probe_once()

        assert mc.backends[0].healthy is True
        assert mc.backends[0].last_error is None

    asyncio.run(_verify_health_error_clear())

