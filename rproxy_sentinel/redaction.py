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
_USERINFO_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.\-]*://)([^/\s@]+)@")
_BEARER_RE = re.compile(
    r"(?i)"
    r"("
    r"(?:Proxy-)?Authorization[\"']?\s*:\s*[\"']?(?:(?:Bearer|Basic|Token)\s+)?"
    r"|"
    r"\bBearer\s+"
    r"|"
    r"\b(?:Basic|Token)\s+(?=(?-i:[A-Za-z0-9._\-~+/=]*(?:[\d_\-~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,}))"
    r")"
    r"(?!(?:Bearer|Basic|Token)\s+\[REDACTED\b|\[REDACTED\b)"
    r"[A-Za-z0-9._\-~+/=]+"
)
_SECRET_KV_RE = re.compile(
    r"(?i)((?:--|\b)(?:password|passwd|pwd|client_secret|secret_key|access_token|refresh_token|auth_token|secret|token|auth|apikey|x-goog-api-key|x-api-key|api[_-]?key)[\"']?\s*[:=]\s*[\"']?)"
    r"(?!\[REDACTED\b)([^\s,;'\"]+)"
)
_API_TOKEN_RE = re.compile(
    r"\b(?:sk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9_]{12,}|"
    r"github_pat_[A-Za-z0-9_]{12,}|gsk_[A-Za-z0-9_-]{12,}|pplx-[A-Za-z0-9_-]{12,}|"
    r"nvapi-[A-Za-z0-9_-]{12,}|csk-[A-Za-z0-9_-]{12,}|hf_[A-Za-z0-9]{12,}|"
    r"AQ\.[A-Za-z0-9_-]{12,}|SG\.[A-Za-z0-9._-]{12,}|"
    r"xox[baprs]-[A-Za-z0-9-]{10,}|AIza[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16})\b"
)
_WIN_USER_PATH_RE = re.compile(
    r"(?i)([A-Z]:[\\/]+Users[\\/]+)(?!(?:Public|All\s+Users|Default(?:\s+User)?|<USER>|\[REDACTED-USER\])(?:[\\/]|$))([^\\/:*?\"<>|\r\n';]+)"
)
_LINUX_HOME_PATH_RE = re.compile(
    r"(/home/)(?!(?:<USER>|linuxbrew|\[REDACTED-USER\])(?:/|$))([^/\s\\:*?\"<>|\r\n';]+)"
)

_EXPLICIT_LOCAL_V4_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
)


def is_public_ip(value: str) -> bool:
    """Return True if *value* parses as a non-local public or routable/TEST-NET IP."""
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

    if addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified:
        return False
    if isinstance(addr, ipaddress.IPv4Address):
        if any(addr in net for net in _EXPLICIT_LOCAL_V4_NETS) or addr in ipaddress.ip_network("0.0.0.0/8"):
            return False
        return True
    return not addr.is_private and not addr.is_reserved


def format_host(host: str, redact: bool = True) -> str:
    """Redact *host* if it is a non-loopback public IP and *redact* is enabled."""
    if redact and is_public_ip(host):
        return REDACTED_IP
    return host


def redact_text(text: str, redact: bool = True) -> str:
    """Scrub URL credentials/secrets and mask non-loopback public IPs with [REDACTED-IP]."""
    if not text:
        return text

    result = _USERINFO_RE.sub(r"\1[REDACTED]@", text)
    result = _BEARER_RE.sub(r"\1[REDACTED]", result)
    result = _SECRET_KV_RE.sub(r"\1[REDACTED]", result)
    result = _API_TOKEN_RE.sub("[REDACTED]", result)
    result = _WIN_USER_PATH_RE.sub(r"\1[REDACTED-USER]", result)
    result = _LINUX_HOME_PATH_RE.sub(r"\1[REDACTED-USER]", result)
    if not redact:
        return result

    def _replace_v6(match: re.Match[str]) -> str:
        token = match.group(0)
        if ":" not in token:
            return token
        return REDACTED_IP if is_public_ip(token) else token

    def _replace_v4(match: re.Match[str]) -> str:
        token = match.group(0)
        return REDACTED_IP if is_public_ip(token) else token

    result = _IPV6_CANDIDATE_RE.sub(_replace_v6, result)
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
