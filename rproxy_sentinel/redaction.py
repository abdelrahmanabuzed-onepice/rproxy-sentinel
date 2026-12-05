"""Public IP redaction utilities for logs and telemetry output."""

from __future__ import annotations

import ipaddress
import logging
import re
from typing import Optional

REDACTED_IP = "[REDACTED-IP]"

_IPV4_CANDIDATE_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6_CANDIDATE_RE = re.compile(
    r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}(?:(?:\d{1,3}\.){3}\d{1,3}|[0-9A-Fa-f]{0,4})(?![0-9A-Fa-f:.])"
)


def is_public_ip(value: str) -> bool:
    """Return True if *value* parses as a non-loopback public IP address."""
    candidate = value.strip()
    if candidate.startswith("[") and candidate.endswith("]"):
        candidate = candidate[1:-1]
    if "%" in candidate:
        candidate = candidate.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(candidate)
    except ValueError:
        return False

    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    return bool(
        addr.is_global
        and not addr.is_loopback
        and not addr.is_private
        and not addr.is_link_local
        and not addr.is_reserved
        and not addr.is_multicast
        and not addr.is_unspecified
    )


def format_host(host: str, redact: bool = True) -> str:
    """Redact *host* if it is a non-loopback public IP and *redact* is enabled."""
    if redact and is_public_ip(host):
        return REDACTED_IP
    return host


def redact_text(text: str, redact: bool = True) -> str:
    """Replace any non-loopback public IPv4/IPv6 addresses in *text* with [REDACTED-IP]."""
    if not redact or not text:
        return text

    def _replace_v6(match: re.Match[str]) -> str:
        token = match.group(0)
        if ":" not in token:
            return token
        return REDACTED_IP if is_public_ip(token) else token

    def _replace_v4(match: re.Match[str]) -> str:
        token = match.group(0)
        return REDACTED_IP if is_public_ip(token) else token

    result = _IPV6_CANDIDATE_RE.sub(_replace_v6, text)
    result = _IPV4_CANDIDATE_RE.sub(_replace_v4, result)
    return result


class RedactingFormatter(logging.Formatter):
    """Logging formatter that scrubs non-loopback public IPs from emitted log lines."""

    def __init__(
        self,
        fmt: Optional[str] = None,
        datefmt: Optional[str] = None,
        redact: bool = True,
    ) -> None:
        super().__init__(fmt=fmt, datefmt=datefmt)
        self.redact = redact

    def format(self, record: logging.LogRecord) -> str:
        rendered = super().format(record)
        return redact_text(rendered, redact=self.redact)
