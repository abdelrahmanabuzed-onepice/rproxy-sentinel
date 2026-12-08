"""Unit tests for configuration validation and public IP redaction."""

from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest

from rproxy_sentinel.config import ProxyConfig, load_config, parse_backend_spec
from rproxy_sentinel.redaction import REDACTED_IP, RedactingFormatter, format_host, is_public_ip, redact_text


def test_parse_backend_spec_variants() -> None:
    b1 = parse_backend_spec("127.0.0.1:9001")
    assert b1.host == "127.0.0.1"
    assert b1.port == 9001

    b2 = parse_backend_spec("[::1]:8443")
    assert b2.host == "::1"
    assert b2.port == 8443

    with pytest.raises(ValueError):
        parse_backend_spec("127.0.0.1")
    with pytest.raises(ValueError):
        parse_backend_spec("127.0.0.1:notaport")
    with pytest.raises(ValueError):
        parse_backend_spec("127.0.0.1:70000")
    with pytest.raises(ValueError):
        parse_backend_spec("[::1:9000")


def test_load_config_utf8_and_defaults(tmp_path: Path) -> None:
    cfg_file = tmp_path / "config.json"
    payload = {
        "backends": [
            {"host": "127.0.0.1", "port": 9001, "name": "node-α"},
            "127.0.0.1:9002",
        ],
        "strategy": "least_connections",
    }
    cfg_file.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")

    cfg = load_config(cfg_file)
    assert cfg.listen_host == "127.0.0.1"
    assert cfg.listen_port == 8080
    assert cfg.metrics_host == "127.0.0.1"
    assert cfg.metrics_port == 9100
    assert cfg.strategy == "least_connections"
    assert cfg.redact_public_ips is True
    assert len(cfg.backends) == 2
    assert cfg.backends[0].label == "node-α"
    assert cfg.backends[1].label == "127.0.0.1:9002"


def test_config_validation_rejects_invalid_values() -> None:
    with pytest.raises(ValueError):
        ProxyConfig.from_dict({"backends": []})
    with pytest.raises(ValueError):
        ProxyConfig.from_dict({"backends": ["127.0.0.1:9001"], "strategy": "random"})
    with pytest.raises(ValueError):
        ProxyConfig.from_dict({"backends": ["127.0.0.1:9001"], "listen_port": 70000})
    with pytest.raises(ValueError):
        ProxyConfig.from_dict({"backends": ["127.0.0.1:9001"], "listen_port": True})
    with pytest.raises(ValueError):
        ProxyConfig.from_dict({"backends": ["127.0.0.1:9001"], "listen_host": None})
    with pytest.raises(ValueError):
        ProxyConfig.from_dict({"backends": ["127.0.0.1:9001"], "connect_timeout": 0})
    with pytest.raises(ValueError):
        ProxyConfig.from_dict({"backends": ["127.0.0.1:9001"], "connect_timeout": float("nan")})
    with pytest.raises(ValueError):
        ProxyConfig.from_dict({"backends": ["127.0.0.1:9001"], "redact_public_ips": "false"})
    with pytest.raises(ValueError):
        ProxyConfig.from_dict({"backends": [{"host": None, "port": 9001}]})
    with pytest.raises(ValueError):
        ProxyConfig.from_dict({"backends": [{"host": "127.0.0.1", "port": True}]})
    with pytest.raises(ValueError):
        ProxyConfig.from_dict({"backends": ["127.0.0.1:9001"], "circuit_breaker": {"failure_threshold": 0}})


def test_public_ip_redaction() -> None:
    # Loopback and RFC1918 private addresses must NOT be redacted
    assert is_public_ip("127.0.0.1") is False
    assert is_public_ip("::1") is False
    assert is_public_ip("::ffff:127.0.0.1") is False
    assert is_public_ip("10.0.0.5") is False
    assert is_public_ip("192.168.1.20") is False
    assert format_host("127.0.0.1", redact=True) == "127.0.0.1"

    # Non-loopback public IPv4, IPv6, and IPv4-mapped IPv6 MUST be redacted when enabled
    assert is_public_ip("8.8.8.8") is True
    assert is_public_ip("93.184.216.34") is True
    assert is_public_ip("2001:4860:4860::8888") is True
    assert is_public_ip("::ffff:8.8.8.8") is True
    assert format_host("8.8.8.8", redact=True) == REDACTED_IP
    assert format_host("::ffff:8.8.8.8", redact=True) == REDACTED_IP
    assert format_host("8.8.8.8", redact=False) == "8.8.8.8"

    raw = "Connect error to 93.184.216.34:443 via 127.0.0.1:8080, 2001:4860:4860::8888, and ::ffff:8.8.8.8 (loop ::ffff:127.0.0.1)"
    redacted = redact_text(raw, redact=True)
    assert "93.184.216.34" not in redacted
    assert "2001:4860:4860::8888" not in redacted
    assert "8.8.8.8" not in redacted
    assert "127.0.0.1:8080" in redacted
    assert "::ffff:127.0.0.1" in redacted
    assert redacted.count(REDACTED_IP) == 3


def test_redacting_log_formatter() -> None:
    formatter = RedactingFormatter("%(levelname)s %(message)s", redact=True)
    record = logging.LogRecord(
        name="test",
        level=logging.WARNING,
        pathname=__file__,
        lineno=1,
        msg="Upstream %s unreachable from %s",
        args=("8.8.4.4", "127.0.0.1"),
        exc_info=None,
    )
    rendered = formatter.format(record)
    assert "8.8.4.4" not in rendered
    assert REDACTED_IP in rendered
    assert "127.0.0.1" in rendered


def test_secret_userinfo_and_testnet_ip_redaction() -> None:
    assert is_public_ip("198.51.100.42") is True
    assert is_public_ip("100.64.0.1") is True
    assert is_public_ip("172.16.5.4") is False

    msg = "socks5://alice:s3cr3t@198.51.100.42:1080 failed token=tok_xyz password=pw_abc"
    cleaned = redact_text(msg, redact=True)
    assert "alice:s3cr3t" not in cleaned
    assert "198.51.100.42" not in cleaned
    assert "tok_xyz" not in cleaned
    assert "pw_abc" not in cleaned
    assert REDACTED_IP in cleaned
    assert "[REDACTED]" in cleaned


def test_bearer_modern_api_tokens_win_paths_and_max_connections_validation() -> None:
    sample = (
        r"C:\Users\abdelrahman\rproxy.json & C:\Users\Public\ok.txt "
        "Authorization: Bearer tokSecret999 "
        "sk-ant-api03-abcdef1234567890 gsk_abcdef1234567890 AQ.Abcdef1234567890abcd "
        "SG.Abcdef1234567890.xyz AIzaSyAbcdef123456789012345678 AKIAIOSFODNN7EXAMPLE"
    )
    cleaned = redact_text(sample, redact=True)
    assert r"C:\Users\[REDACTED-USER]\rproxy.json" in cleaned
    assert r"C:\Users\Public\ok.txt" in cleaned
    assert "abdelrahman" not in cleaned
    assert "tokSecret999" not in cleaned
    for leaked in (
        "sk-ant-api03-abcdef1234567890",
        "gsk_abcdef1234567890",
        "AQ.Abcdef1234567890abcd",
        "SG.Abcdef1234567890.xyz",
        "AIzaSyAbcdef123456789012345678",
        "AKIAIOSFODNN7EXAMPLE",
    ):
        assert leaked not in cleaned

    with pytest.raises(ValueError):
        ProxyConfig.from_dict({"backends": ["127.0.0.1:9001"], "max_connections": -1})
    cfg = ProxyConfig.from_dict({"backends": ["127.0.0.1:9001"], "max_connections": 64})
    assert cfg.max_connections == 64


def test_redaction_forward_slash_win_path_token_auth_and_cidr_config_validation() -> None:
    sample = (
        "cfg=C:/Users/abdelrahman/secrets.json public=C:/Users/Public/ok.txt "
        "Authorization: Token tok_alpha9876 x-api-key: keySecret55"
    )
    once = redact_text(sample, redact=True)
    twice = redact_text(once, redact=True)
    assert once == twice
    assert "C:/Users/[REDACTED-USER]/secrets.json" in once
    assert "C:/Users/Public/ok.txt" in once
    assert "abdelrahman" not in once
    assert "tok_alpha9876" not in once
    assert "keySecret55" not in once

    with pytest.raises(ValueError):
        ProxyConfig.from_dict({"backends": ["127.0.0.1:9001"], "max_connections_per_ip": -2})
    with pytest.raises(ValueError):
        ProxyConfig.from_dict({"backends": ["127.0.0.1:9001"], "allowed_client_cidrs": ["not-a-cidr"]})

    acl_cfg = ProxyConfig.from_dict({
        "backends": ["127.0.0.1:9001"],
        "max_connections_per_ip": 4,
        "allowed_client_cidrs": ["127.0.0.1/32", "10.0.0.0/8"],
    })
    assert acl_cfg.max_connections_per_ip == 4
    assert acl_cfg.allowed_client_cidrs == ("127.0.0.1/32", "10.0.0.0/8")


def test_redaction_proxy_auth_quoted_kv_prose_and_all_users() -> None:
    sample = (
        'Proxy-Authorization: Basic dXNlcjpwYXNz '
        'Authorization: rawtok444 '
        '--password=flagSecret password="qSec!" "client_secret": "sec_12345" '
        'x-goog-api-key: goog_9988 gho_testtoken1234 github_pat_1234567890abcd '
        'Basic docs explain Token bucket limits '
        r'C:\Users\All Users\Shared\cfg.ini and C:\Users\abdelrahman\Desktop\key.txt'
    )
    once = redact_text(sample, redact=True)
    twice = redact_text(once, redact=True)
    assert once == twice
    assert "Proxy-Authorization: Basic [REDACTED]" in once
    assert "dXNlcjpwYXNz" not in once
    assert "Authorization: [REDACTED]" in once
    assert "rawtok444" not in once
    assert "flagSecret" not in once
    assert 'password="[REDACTED]"' in once
    assert "qSec!" not in once
    assert '"client_secret": "[REDACTED]"' in once
    assert "sec_12345" not in once
    assert "goog_9988" not in once
    assert "gho_testtoken1234" not in once
    assert "github_pat_1234567890abcd" not in once
    assert "Basic docs explain Token bucket limits" in once
    assert r"C:\Users\All Users\Shared\cfg.ini" in once
    assert r"C:\Users\[REDACTED-USER]\Desktop\key.txt" in once
    assert "abdelrahman" not in once


def test_redaction_linux_home_refresh_token_and_12char_provider_keys() -> None:
    sample = (
        "linux=/home/abdelrahman/.config/proxy.json "
        "refresh_token=rt_secret_val secret_key=skey_secret_val "
        "sk-live-AbCdEf123456 gsk_AbCdEf123456 pplx-AbCdEf123456 AIzaAbCdEf1234567890"
    )
    once = redact_text(sample, redact=True)
    assert once == redact_text(once, redact=True)
    assert "/home/[REDACTED-USER]/.config/proxy.json" in once
    for leaked in (
        "abdelrahman",
        "rt_secret_val",
        "skey_secret_val",
        "sk-live-AbCdEf123456",
        "gsk_AbCdEf123456",
        "pplx-AbCdEf123456",
        "AIzaAbCdEf1234567890",
    ):
        assert leaked not in once


def test_cycle350_nonnumeric_port_extended_secrets_ancestor_guards_and_cli_timeouts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import os
    import stat
    from types import SimpleNamespace
    from urllib.request import OpenerDirector

    from rproxy_sentinel import cli, telemetry
    from rproxy_sentinel.config import BackendConfig
    from rproxy_sentinel.redaction import has_symlink_or_reparse_ancestor, is_symlink_or_reparse

    # 1. nonnumeric port + extended secrets + non-str inputs
    msg = (
        "InvalidURL: nonnumeric port: 'alice:SuperPass99@198.51.100.42' "
        "proxy_password=pSecret1 smtp_pass=sSecret2 session_token=sess3 "
        "csrf_token=csrf4 x-csrf-token: xcsrf5"
    )
    once = redact_text(msg)
    for leaked in ("alice", "SuperPass99", "pSecret1", "sSecret2", "sess3", "csrf4", "xcsrf5", "198.51.100.42"):
        assert leaked not in once
    assert REDACTED_IP in once
    assert redact_text(once) == once
    assert redact_text(None) == ""  # type: ignore[arg-type]
    assert redact_text(12345) == "12345"  # type: ignore[arg-type]
    assert is_public_ip(None) is False  # type: ignore[arg-type]

    # 2. non-string log_level rejected cleanly
    with pytest.raises(ValueError, match="log_level"):
        ProxyConfig(backends=[BackendConfig(host="127.0.0.1", port=9001)], log_level=123)  # type: ignore[arg-type]

    # 3. Ancestor symlink/reparse rejection + safe OneDrive cloud tag pass-through
    safe_dir = tmp_path / "safe_dir"
    safe_dir.mkdir()
    cfg_file = safe_dir / "config.json"
    cfg_file.write_text(json.dumps({"backends": ["127.0.0.1:9001"]}), encoding="utf-8")
    assert has_symlink_or_reparse_ancestor(cfg_file) is False

    real_lstat = os.lstat

    def _onedrive_lstat(path_arg: object, *args: object, **kwargs: object) -> object:
        if os.fspath(path_arg) == str(safe_dir):
            return SimpleNamespace(
                st_mode=stat.S_IFDIR | 0o755,
                st_file_attributes=0x400,
                st_reparse_tag=0x9000101A,
            )
        return real_lstat(path_arg, *args, **kwargs)  # type: ignore[arg-type]

    with monkeypatch.context() as m:
        m.setattr(os, "lstat", _onedrive_lstat)
        assert is_symlink_or_reparse(safe_dir) is False
        assert has_symlink_or_reparse_ancestor(cfg_file) is False

    def _junction_parent_lstat(path_arg: object, *args: object, **kwargs: object) -> object:
        if os.fspath(path_arg) == str(safe_dir):
            return SimpleNamespace(
                st_mode=stat.S_IFDIR | 0o755,
                st_file_attributes=0x400,
                st_reparse_tag=0xA0000003,
            )
        return real_lstat(path_arg, *args, **kwargs)  # type: ignore[arg-type]

    with monkeypatch.context() as m:
        m.setattr(os, "lstat", _junction_parent_lstat)
        assert has_symlink_or_reparse_ancestor(cfg_file) is True
        with pytest.raises(ValueError, match="Unsafe symlink/reparse config path"):
            load_config(cfg_file)

    with monkeypatch.context() as m:
        m.setattr(telemetry, "has_symlink_or_reparse_ancestor", lambda _p: True)
        assert "<!doctype html>" in telemetry._load_dashboard_html().lower()
        assert "RProxy Sentinel Telemetry HUD" in telemetry._load_dashboard_html()

    # 4. cli.fetch_status non-positive/bool/NaN timeout resets to 3.0s
    seen_timeouts: list[float] = []

    class _FakeResp:
        def __enter__(self) -> "_FakeResp":
            return self

        def __exit__(self, *args: object) -> None:
            return None

        def read(self, _limit: int) -> bytes:
            return b'{"ok":true}'

    def _fake_open(self: OpenerDirector, req: object, timeout: float = 0.0) -> _FakeResp:
        seen_timeouts.append(timeout)
        return _FakeResp()

    with monkeypatch.context() as m:
        m.setattr(OpenerDirector, "open", _fake_open)
        for bad_timeout in (-5.0, 0.0, True, float("nan")):
            body = cli.fetch_status("http://127.0.0.1:9100/status", timeout=bad_timeout)  # type: ignore[arg-type]
            assert '"ok": true' in body
    assert seen_timeouts == [3.0, 3.0, 3.0, 3.0]


def test_cycle_396_zone_ipv6_apikey_telemetry_fallback_and_cli_http_exception(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Verify bracketed/%zone/mapped IPv6 + ApiKey redaction, S_ISLNK fallback, telemetry OSError fallback, and CLI HTTPException handling."""
    import http.client
    import os
    import stat
    from types import SimpleNamespace

    from rproxy_sentinel import cli, telemetry
    from rproxy_sentinel.redaction import is_symlink_or_reparse

    # 1. Bracketed/%zone/IPv4-mapped IPv6 + Authorization: ApiKey + partial stat S_ISLNK
    raw = (
        "peer=[2001:4860:4860::8888%eth0] bare=2001:4860:4860::8844%wlan0 mapped=::ffff:203.0.113.5%eth0 "
        "local=[fe80::1%eth0] hdr='Authorization: ApiKey keySecret991'"
    )
    cleaned = redact_text(raw, redact=True)
    assert redact_text(cleaned, redact=True) == cleaned
    for leak in ("2001:4860:4860::8888", "2001:4860:4860::8844", "203.0.113.5", "keySecret991", "[[REDACTED-IP]]", "%wlan0", "::ffff:"):
        assert leak not in cleaned
    assert "peer=[REDACTED-IP]" in cleaned
    assert "bare=[REDACTED-IP]" in cleaned
    assert "mapped=[REDACTED-IP]" in cleaned
    assert "local=[fe80::1%eth0]" in cleaned

    sample = tmp_path / "stub.json"
    sample.write_text("{}", encoding="utf-8")
    with monkeypatch.context() as m:
        m.setattr(os.path, "islink", lambda _p: False)
        m.setattr(os, "lstat", lambda _p: SimpleNamespace(st_mode=stat.S_IFLNK, st_file_attributes=0))
        assert is_symlink_or_reparse(sample) is True
        m.setattr(os, "lstat", lambda _p: SimpleNamespace(st_file_attributes=0))
        assert is_symlink_or_reparse(sample) is False

    # 2. CLI --status catches http.client.HTTPException cleanly with redacted stderr
    with monkeypatch.context() as m:
        m.setattr(
            cli,
            "fetch_status",
            lambda *_a, **_kw: (_ for _ in ()).throw(
                http.client.RemoteDisconnected("peer 203.0.113.77 dropped connection")
            ),
        )
        rc = cli.main(["--status", "--metrics-url", "http://127.0.0.1:9100/metrics"])
        assert rc == 1
    err = capsys.readouterr().err
    assert "203.0.113.77" not in err
    assert REDACTED_IP in err

    # 3. Telemetry dashboard falls back cleanly on OSError during read
    fake_file = tmp_path / "dash.html"
    fake_file.write_text("<html>custom</html>", encoding="utf-8")
    real_open = open
    with monkeypatch.context() as m:
        m.setattr(telemetry, "_DASHBOARD_PATH", fake_file)
        m.setattr(
            "builtins.open",
            lambda *a, **kw: (_ for _ in ()).throw(OSError("io fail"))
            if str(a[0]) == str(fake_file)
            else real_open(*a, **kw),
        )
        assert "RProxy Sentinel Telemetry HUD" in telemetry._load_dashboard_html()


def test_cycle_420_apikey_prometheus_open_circuit_toctou_cfg_dashboard_cap_and_cli_size_guard(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify standalone ApiKey/Api-Key, Prometheus OPEN circuit parity, TOCTOU load_config, bounded dashboard, and >1 MiB CLI status rejection."""
    import os
    import stat
    from types import SimpleNamespace
    from urllib.request import OpenerDirector

    from rproxy_sentinel import cli, config, metrics, redaction, telemetry
    from rproxy_sentinel.circuit_breaker import CircuitBreaker, CircuitState

    # 1. Standalone ApiKey/Api-Key + prose safety + --api-key separation + token=ApiKey idempotence
    raw = (
        "standalone ApiKey standAlone~Key12345 "
        "hdr Api-Key Proxy~Secret_99 "
        "token=ApiKey Secret~Key_1234 "
        "--api-key cliSecret99 "
        "note=the apikey is missing"
    )
    cleaned = redact_text(raw, redact=True)
    assert redact_text(cleaned, redact=True) == cleaned
    for leak in ("standAlone~Key12345", "Proxy~Secret_99", "Secret~Key_1234", "cliSecret99"):
        assert leak not in cleaned
    assert "token=ApiKey [REDACTED]" in cleaned
    assert "--api-key [REDACTED]" in cleaned
    assert "the apikey is missing" in cleaned

    # 2. Prometheus rproxy_backend_healthy must report 0 when circuit breaker is OPEN (case parity with CircuitState.OPEN)
    collector = metrics.MetricsCollector.from_configs(
        backends=[config.BackendConfig(host="127.0.0.1", port=9001, name="up-1")],
        cb_config=config.CircuitBreakerConfig(failure_threshold=1),
        strategy="round_robin",
        listen_host="127.0.0.1",
        listen_port=8080,
    )
    collector.backends[0].circuit_breaker.record_failure()
    assert collector.backends[0].circuit_breaker.state is CircuitState.OPEN
    prom = collector.to_prometheus()
    assert "rproxy_healthy_backends 0" in prom
    assert 'rproxy_backend_healthy{backend="up-1",index="0"} 0' in prom

    # 3. load_config TOCTOU-free size bound + S_ISREG FIFO guard
    cfg_file = tmp_path / "proxy_toctou.json"
    cfg_file.write_text(json.dumps({"backends": ["127.0.0.1:9001"]}), encoding="utf-8")
    real_open = open

    class _GrowingCfg:
        def fileno(self) -> int:
            return -1

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self, n: int = -1) -> bytes:
            return b"{" * (config._MAX_CONFIG_BYTES + 4)

    with monkeypatch.context() as m:
        m.setattr(redaction.os, "fstat", lambda _fd: SimpleNamespace(st_mode=0o100644))
        m.setattr(
            "builtins.open",
            lambda *a, **k: _GrowingCfg() if str(a[0]) == str(cfg_file) else real_open(*a, **k),
        )
        with pytest.raises(ValueError, match="maximum allowed size"):
            load_config(cfg_file)

    with monkeypatch.context() as m:
        m.setattr(redaction.os, "fstat", lambda _fd: SimpleNamespace(st_mode=stat.S_IFIFO | 0o600))
        with pytest.raises(ValueError, match="regular file"):
            load_config(cfg_file)

    # 4. Dashboard loader rejects oversized HTML and cli.fetch_status rejects >1 MiB payloads
    dash = tmp_path / "dash_big.html"
    dash.write_text("<html>big</html>", encoding="utf-8")
    with monkeypatch.context() as m:
        m.setattr(telemetry, "_DASHBOARD_PATH", dash)
        m.setattr(telemetry, "_MAX_DASHBOARD_BYTES", 8)
        assert "RProxy Sentinel Telemetry HUD" in telemetry._load_dashboard_html()

    class _HugeResp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self, _limit: int) -> bytes:
            return b"x" * 1_048_577

    with monkeypatch.context() as m:
        m.setattr(OpenerDirector, "open", lambda *_a, **_kw: _HugeResp())
        with pytest.raises(ValueError, match="1 MiB limit"):
            cli.fetch_status("http://127.0.0.1:9100/metrics")


def test_cycle_446_hyphen_prose_cli_flags_fail_closed_toctou_dashboard_and_cross_origin_redirects(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify hyphen-prose preservation, single/double CLI flags, fail-closed lstat, dev/ino TOCTOU parity, dashboard lstat, and cross-origin redirect header stripping."""
    import errno
    import http.client
    import io
    import os
    import stat
    from types import SimpleNamespace
    import urllib.request

    from rproxy_sentinel import cli, redaction, telemetry
    from rproxy_sentinel.redaction import (
        has_symlink_or_reparse_ancestor,
        is_symlink_or_reparse,
        read_safe_text_file,
    )

    # 1. Hyphen-prose preservation + single/double CLI flags + idempotence
    prose_and_flags = (
        "non-bearer header; non-secret value; post-token summary; pre-auth check; "
        "-api-key cliSingle99 -token singleTok88 --secret dblSec77 Bearer tokReal_123"
    )
    scrubbed = redact_text(prose_and_flags, redact=True)
    assert redact_text(scrubbed, redact=True) == scrubbed
    assert "non-bearer header" in scrubbed
    assert "non-secret value" in scrubbed
    assert "post-token summary" in scrubbed
    assert "pre-auth check" in scrubbed
    for secret in ("cliSingle99", "singleTok88", "dblSec77", "tokReal_123"):
        assert secret not in scrubbed
    assert "-api-key [REDACTED]" in scrubbed
    assert "-token [REDACTED]" in scrubbed
    assert "--secret [REDACTED]" in scrubbed
    assert "Bearer [REDACTED]" in scrubbed

    # 2. Fail-closed symlink/reparse checks on invalid inputs & non-ENOENT OSErrors
    for bad_path in (None, 123, "", "   ", "bad\x00cfg"):
        assert is_symlink_or_reparse(bad_path) is True  # type: ignore[arg-type]
        assert has_symlink_or_reparse_ancestor(bad_path) is True  # type: ignore[arg-type]

    cfg_file = tmp_path / "proxy_safe.json"
    cfg_file.write_text(json.dumps({"backends": ["127.0.0.1:9001"]}), encoding="utf-8")

    with monkeypatch.context() as m:
        m.setattr(os.path, "islink", lambda _p: False)
        m.setattr(os, "lstat", lambda _p: (_ for _ in ()).throw(PermissionError("denied")))
        assert is_symlink_or_reparse(cfg_file) is True
        m.setattr(os, "lstat", lambda _p: (_ for _ in ()).throw(OSError(errno.ELOOP, "loop")))
        assert is_symlink_or_reparse(cfg_file) is True
        m.setattr(os, "lstat", lambda _p: (_ for _ in ()).throw(FileNotFoundError("missing")))
        assert is_symlink_or_reparse(cfg_file) is False

    # 3. lstat regular-file gate before open + fstat dev/ino TOCTOU parity + fd size guard
    with monkeypatch.context() as m:
        m.setattr(redaction, "is_symlink_or_reparse", lambda _p: False)
        m.setattr(redaction, "has_symlink_or_reparse_ancestor", lambda _p: False)
        m.setattr(
            redaction.os,
            "lstat",
            lambda _p: SimpleNamespace(st_mode=stat.S_IFIFO | 0o600, st_size=10, st_dev=1, st_ino=100),
        )
        with pytest.raises(ValueError, match="regular file"):
            read_safe_text_file(cfg_file)

        m.setattr(
            redaction.os,
            "lstat",
            lambda _p: SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_size=10, st_dev=1, st_ino=100),
        )
        m.setattr(
            redaction.os,
            "fstat",
            lambda _fd: SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_size=10, st_dev=1, st_ino=200),
        )
        with pytest.raises(ValueError, match="TOCTOU mismatch"):
            read_safe_text_file(cfg_file)

        m.setattr(
            redaction.os,
            "fstat",
            lambda _fd: SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_size=9999999, st_dev=1, st_ino=100),
        )
        with pytest.raises(ValueError, match="maximum allowed size"):
            read_safe_text_file(cfg_file, max_bytes=1024)

    # 4. Telemetry dashboard rejects non-regular files via lstat cleanly
    fake_dash = tmp_path / "dash_fifo.html"
    fake_dash.write_text("<html>fifo</html>", encoding="utf-8")
    with monkeypatch.context() as m:
        m.setattr(telemetry, "_DASHBOARD_PATH", fake_dash)
        m.setattr(telemetry, "is_symlink_or_reparse", lambda _p: False)
        m.setattr(telemetry, "has_symlink_or_reparse_ancestor", lambda _p: False)
        m.setattr(
            telemetry.os,
            "lstat",
            lambda _p: SimpleNamespace(st_mode=stat.S_IFIFO | 0o600, st_size=16),
        )
        assert "RProxy Sentinel Telemetry HUD" in telemetry._load_dashboard_html()

    # 5. Cross-origin redirect strips sensitive headers while same-origin keeps them
    handler = cli._SafeMetricsRedirectHandler()
    fp = io.BytesIO(b"")
    hdrs = http.client.HTTPMessage()

    base_req = urllib.request.Request(
        "http://127.0.0.1:9100/metrics",
        headers={
            "Authorization": "Bearer secret-tok",
            "Proxy-Authorization": "Basic abc",
            "Cookie": "sid=xyz",
            "X-Api-Key": "ak-123",
            "X-Goog-Api-Key": "gk-456",
            "X-Auth-Token": "at-789",
            "Accept": "application/json",
        },
    )
    same_origin = handler.redirect_request(base_req, fp, 302, "Found", hdrs, "http://127.0.0.1:9100/status")
    assert same_origin is not None
    assert same_origin.get_header("Authorization") == "Bearer secret-tok"
    assert same_origin.get_header("X-api-key") == "ak-123"

    cross_origin = handler.redirect_request(base_req, fp, 302, "Found", hdrs, "http://127.0.0.1:9200/status")
    assert cross_origin is not None
    for sensitive in ("Authorization", "Proxy-authorization", "Cookie", "X-api-key", "X-goog-api-key", "X-auth-token"):
        assert cross_origin.get_header(sensitive) is None
    assert cross_origin.get_header("Accept") == "application/json"


def test_cycle_475_hyphen_prose_kv_prom_circuit_emergency_and_405_allow() -> None:
    """Verify basic check-up/non-secret=keepme preservation, Prometheus emergency/circuit/stale gauges, and RFC 9110 Allow header on HTTP 405."""
    import asyncio
    import http.client
    import time
    from rproxy_sentinel.config import BackendConfig, CircuitBreakerConfig
    from rproxy_sentinel.metrics import MetricsCollector
    from rproxy_sentinel.telemetry import TelemetryServer

    sample = (
        "non-secret=keepme non-token=safe non-password=keep non-auth=keep "
        "basic check-up complete token pre-flight passed api-key read-only mode "
        "node[foo-Bearer tokNode88] Basic Secret-Auth99 Api-Key ab_cd12 "
        "app-token=\"HyphenTok88\" helper-203.0.113.77-token=secretVal99.cmd secret=RealPass12"
    )
    cleaned = redact_text(sample, redact=True)
    assert redact_text(cleaned, redact=True) == cleaned
    for kept in (
        "non-secret=keepme",
        "non-token=safe",
        "non-password=keep",
        "non-auth=keep",
        "basic check-up complete",
        "token pre-flight passed",
        "api-key read-only mode",
    ):
        assert kept in cleaned
    for leak in ("tokNode88", "Secret-Auth99", "ab_cd12", "HyphenTok88", "secretVal99", "RealPass12", "203.0.113.77"):
        assert leak not in cleaned
    assert "node[foo-Bearer [REDACTED]]" in cleaned
    assert 'app-token="[REDACTED]"' in cleaned
    assert "helper-[REDACTED-IP]-token=[REDACTED]" in cleaned
    assert "secret=[REDACTED]" in cleaned

    cb_cfg = CircuitBreakerConfig(failure_threshold=1)
    collector = MetricsCollector.from_configs(
        [
            BackendConfig(host="127.0.0.1", port=9001, name="up-open"),
            BackendConfig(host="127.0.0.1", port=9002, name="up-ok"),
        ],
        cb_cfg,
        strategy="round_robin",
        listen_host="127.0.0.1",
        listen_port=8080,
        health_check_interval_seconds=1.0,
    )
    collector.backends[0].circuit_breaker.record_failure()
    collector.backends[1].last_success_monotonic = time.monotonic()
    prom = collector.to_prometheus()
    assert "rproxy_emergency_mode 1" in prom
    assert 'rproxy_backend_circuit_open{backend="up-open",index="0"} 1' in prom
    assert 'rproxy_backend_circuit_open{backend="up-ok",index="1"} 0' in prom
    assert 'rproxy_backend_stale{backend="up-open",index="0"} 1' in prom
    assert 'rproxy_backend_stale{backend="up-ok",index="1"} 0' in prom

    async def _check_405() -> tuple[int, str | None]:
        srv = TelemetryServer(collector, host="127.0.0.1", port=0)
        await srv.start()
        try:
            def _post() -> tuple[int, str | None]:
                conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=3.0)
                try:
                    conn.request("POST", "/metrics", body=b"{}")
                    resp = conn.getresponse()
                    resp.read()
                    return resp.status, resp.getheader("Allow")
                finally:
                    conn.close()

            return await asyncio.to_thread(_post)
        finally:
            await srv.stop()

    status_code, allow_hdr = asyncio.run(_check_405())
    assert status_code == 405
    assert allow_hdr == "GET, HEAD"



