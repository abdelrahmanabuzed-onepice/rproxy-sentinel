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
