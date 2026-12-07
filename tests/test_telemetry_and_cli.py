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



