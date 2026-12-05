"""Integration & unit tests for telemetry HTTP server and CLI entrypoint."""

from __future__ import annotations

import asyncio
import json
import urllib.error
import urllib.request
from pathlib import Path
from typing import Tuple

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
            assert health_body["total_backends"] == 2

            status_m, metrics_body = await asyncio.to_thread(_http_get, f"{base_url}/metrics")
            assert status_m == 200
            assert metrics_body["strategy"] == "round_robin"
            assert metrics_body["listen_host"] == "127.0.0.1"
            assert metrics_body["backends"][0]["host"] == "127.0.0.1"
            # Public IP must be redacted in telemetry JSON
            assert metrics_body["backends"][1]["host"] == REDACTED_IP
            assert "93.184.216.34" not in json.dumps(metrics_body)

            status_404, err_body = await asyncio.to_thread(_http_get, f"{base_url}/nonexistent")
            assert status_404 == 404
            assert "error" in err_body

            cli_output = await asyncio.to_thread(fetch_status, f"{base_url}/status")
            parsed_cli = json.loads(cli_output)
            assert parsed_cli["total_backends"] == 2
            exit_code = await asyncio.to_thread(
                main,
                ["--status", "--metrics-url", f"{base_url}/metrics"],
            )
            assert exit_code == 0
        finally:
            await proxy.stop()

    asyncio.run(run())


def test_cli_config_and_validation(tmp_path: Path) -> None:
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
