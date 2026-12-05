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
            serialized = json.dumps(metrics_body)
            assert "93.184.216.34" not in serialized
            assert "8.8.8.8" not in serialized

            def _get_prom_text() -> str:
                with urllib.request.urlopen(f"{base_url}/prometheus", timeout=3.0) as resp:
                    assert resp.status == 200
                    assert "text/plain" in resp.headers.get("Content-Type", "")
                    return resp.read().decode("utf-8")

            prom_txt = await asyncio.to_thread(_get_prom_text)
            assert "rproxy_active_connections" in prom_txt
            assert "rproxy_backend_connect_p95_ms" in prom_txt
            assert "93.184.216.34" not in prom_txt
            assert "8.8.8.8" not in prom_txt
            assert REDACTED_IP in prom_txt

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
