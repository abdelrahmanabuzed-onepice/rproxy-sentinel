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



