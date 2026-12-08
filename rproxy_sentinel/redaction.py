"""Public IP redaction utilities for logs and telemetry output."""

from __future__ import annotations

import ipaddress
import logging
import os
from pathlib import Path
import re
import stat
from typing import Callable, Optional, Union

REDACTED_IP = "[REDACTED-IP]"

_IPV4_CANDIDATE_RE = re.compile(r"(?<!\d)(?<!\d\.)(\d{1,3}(?:\.\d{1,3}){3})(?!\d|\.\d)")
_IPV6_CORE = r"(?:(?:[0-9A-Fa-f]{0,4}:){2,7}(?:(?:\d{1,3}\.){3}\d{1,3}|[0-9A-Fa-f]{0,4})|::ffff:\d{1,3}(?:\.\d{1,3}){3})(?:%[A-Za-z0-9_.-]+)?"
_BRACKETED_IPV6_RE = re.compile(rf"\[({_IPV6_CORE})\]")
_IPV6_CANDIDATE_RE = re.compile(rf"(?<![0-9A-Fa-f:])({_IPV6_CORE})(?![0-9A-Fa-f:])")
_USERINFO_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.\-]*://)([^/\s@?#]+)@")
_NONNUMERIC_PORT_USERINFO_RE = re.compile(
    r"(nonnumeric port:\s*'?)((?!\[REDACTED\b)[^/'\"@\s]+@)",
    re.I,
)
_BEARER_RE = re.compile(
    r"(?i)"
    r"("
    r"(?:Proxy-)?Authorization[\"']?\s*:\s*[\"']?(?:(?:Bearer|Basic|Token|ApiKey|Api-Key)\s+)?"
    r"|"
    r"(?<!-)\bBearer\s+"
    r"|"
    r"(?<=-)\bbearer\s+(?=(?-i:[A-Za-z0-9._~+/=]*(?:[\d_~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,}))"
    r"|"
    r"(?<!-)\b(?:Basic|Token|ApiKey|Api-Key)\s+(?=(?-i:[A-Za-z0-9._\-~+/=]*(?:[\d_~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,}))"
    r")"
    r"(?!(?:Bearer|Basic|Token|ApiKey|Api-Key)\s+\[REDACTED\b|\[REDACTED\b)"
    r"[A-Za-z0-9._\-~+/=]+"
)
_SECRET_KV_KEY_ALT = (
    r"(?:password|passwd|pwd|proxy[_-]?pass(?:word)?|smtp[_-]?pass(?:word)?|client[_-]?secret|"
    r"secret[_-]?key|private[_-]?key|access[_-]?token|refresh[_-]?token|auth[_-]?token|"
    r"session[_-]?token|id[_-]?token|csrf[_-]?token|x?[_-]?csrftoken|x?[_-]?xsrf[_-]?token|"
    r"secret|token|auth|apikey|x[_-]csrf[_-]token|x[_-](?:goog[_-])?api[_-]key|x[_-]auth[_-]token|"
    r"db[_-]pass(?:word)?|api[_-]?key)"
)
_SECRET_KV_RE = re.compile(
    r"(?i)("
    r"(?:^|(?<=[\s(\[{,;\"'=]))--?" + _SECRET_KV_KEY_ALT + r"\s*(?:=|\s+)\s*[\"']?"
    r"|(?<![A-Za-z0-9_-])" + _SECRET_KV_KEY_ALT + r"[\"']?\s*[:=]\s*[\"']?"
    r"|(?<=-)(?<!\bnon-)\b" + _SECRET_KV_KEY_ALT
    + r"[\"']?\s*[:=]\s*[\"']?(?=(?-i:[^\s\"'&,;\}\])]*(?:[\d_~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,}))"
    r")"
    r"(?!(?:Bearer|Basic|Token|ApiKey|Api-Key)\s+\[REDACTED\b|\[REDACTED\b)([^\s,;'\"&\]})]+)"
)
_API_TOKEN_RE = re.compile(
    r"\b(?:sk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9_]{12,}|"
    r"github_pat_[A-Za-z0-9_]{12,}|gsk_[A-Za-z0-9_-]{12,}|pplx-[A-Za-z0-9_-]{12,}|"
    r"nvapi-[A-Za-z0-9_-]{12,}|csk-[A-Za-z0-9_-]{12,}|hf_[A-Za-z0-9_-]{12,}|"
    r"AQ\.[A-Za-z0-9_-]{12,}|SG\.(?:[A-Za-z0-9_-]{12,}(?:\.[A-Za-z0-9_-]+)?|[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,})|"
    r"xox[baprs]-[A-Za-z0-9-]{10,}|AIza[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16})\b"
)
_WIN_USER_PATH_RE = re.compile(
    r"(?i)([A-Z]:[\\/]+Users[\\/]+)(?!(?:Public|All\s+Users|Default(?:\s+User)?|<USER>|\[REDACTED-USER\])(?:[\\/]|$|;|,|\]|\}|\)|\"|'|\s))([^\\/:*?\"<>|\r\n';\]},)]+)"
)
_LINUX_HOME_PATH_RE = re.compile(
    r"(/home/)(?!(?:<USER>|linuxbrew|\[REDACTED-USER\])(?:/|$|;|,|\]|\}|\)|\"|'|\s))([^/\s\\:*?\"<>|\r\n';\]},)]+)"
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
    if not isinstance(value, str):
        return False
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
    if not isinstance(host, str):
        if host is None:
            return ""
        return redact_text(str(host), redact=redact)
    if redact and is_public_ip(host):
        return REDACTED_IP
    return host


def redact_text(text: str, redact: bool = True) -> str:
    """Scrub URL credentials/secrets and mask non-loopback public IPs with [REDACTED-IP]."""
    if not isinstance(text, str):
        if text is None:
            return ""
        text = str(text)
    if not text:
        return text

    result = _USERINFO_RE.sub(r"\1[REDACTED]@", text)
    result = _NONNUMERIC_PORT_USERINFO_RE.sub(r"\1[REDACTED]@", result)
    result = _BEARER_RE.sub(r"\1[REDACTED]", result)
    result = _SECRET_KV_RE.sub(r"\1[REDACTED]", result)
    result = _API_TOKEN_RE.sub("[REDACTED]", result)
    result = _WIN_USER_PATH_RE.sub(r"\1[REDACTED-USER]", result)
    result = _LINUX_HOME_PATH_RE.sub(r"\1[REDACTED-USER]", result)
    if not redact:
        return result

    def _replace_v6(match: re.Match[str]) -> str:
        token = match.group(1)
        bare = token.split("%", 1)[0]
        if "::" not in bare and bare.count(":") < 3:
            return match.group(0)
        return REDACTED_IP if is_public_ip(bare) else match.group(0)

    def _replace_v4(match: re.Match[str]) -> str:
        token = match.group(1)
        return REDACTED_IP if is_public_ip(token) else token

    result = _BRACKETED_IPV6_RE.sub(_replace_v6, result)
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


_DANGEROUS_REPARSE_TAGS = {0xA000000C, 0xA0000003}


def has_control_chars(value: str) -> bool:
    """Return True if *value* contains ASCII control characters (0x00-0x1f or 0x7f)."""
    return any(ord(ch) < 32 or ord(ch) == 127 for ch in value)


def _coerce_safe_path_str(path: object) -> Optional[str]:
    """Return validated filesystem path string or None on invalid/blank/control input."""
    try:
        raw = os.fspath(path)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None
    if not isinstance(raw, str) or not raw.strip() or has_control_chars(raw):
        return None
    return raw


def is_symlink_or_reparse(path: object) -> bool:
    """Return True if *path* is invalid, unreadable, or a symlink/NTFS junction/mount (fail-closed)."""
    raw = _coerce_safe_path_str(path)
    if raw is None:
        return True
    try:
        if os.path.islink(raw):
            return True
        st = os.lstat(raw)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    if stat.S_ISLNK(getattr(st, "st_mode", 0)):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    if attrs & 0x400:
        tag = getattr(st, "st_reparse_tag", 0)
        return tag == 0 or tag in _DANGEROUS_REPARSE_TAGS
    return False


def has_symlink_or_reparse_ancestor(path: object) -> bool:
    """Return True if *path* or any non-root ancestor directory is invalid, unreadable, or a symlink/reparse point."""
    raw = _coerce_safe_path_str(path)
    if raw is None:
        return True
    try:
        candidate = Path(os.path.abspath(raw))
    except (OSError, ValueError):
        return True
    for check_path in (candidate, *candidate.parents):
        if check_path.parent == check_path:
            continue
        if is_symlink_or_reparse(check_path):
            return True
    return False


def read_safe_text_file(
    path: Union[str, Path],
    *,
    max_bytes: int = 2 * 1024 * 1024,
    encoding: str = "utf-8-sig",
    label: str = "file path",
    symlink_check: Optional[Callable[[object], bool]] = None,
    ancestor_check: Optional[Callable[[object], bool]] = None,
) -> str:
    """Safely read a regular local text file enforcing fail-closed lstat/fstat (dev, ino) TOCTOU and byte guards."""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive integer")
    raw = _coerce_safe_path_str(path)
    if raw is None:
        raise ValueError(f"Invalid {label}: empty, non-path, or contains control characters")
    candidate = Path(raw)
    chk_symlink = is_symlink_or_reparse if symlink_check is None else symlink_check
    chk_ancestor = has_symlink_or_reparse_ancestor if ancestor_check is None else ancestor_check
    if chk_symlink(candidate) or chk_ancestor(candidate):
        raise ValueError(f"Unsafe symlink/reparse {label} refused: {candidate}")
    st_lstat = os.lstat(candidate)
    st_pre = candidate.stat()
    st_lstat_mode = getattr(st_lstat, "st_mode", None)
    st_pre_mode = getattr(st_pre, "st_mode", None)
    if (st_lstat_mode is not None and not stat.S_ISREG(st_lstat_mode)) or (
        st_pre_mode is not None and not stat.S_ISREG(st_pre_mode)
    ):
        raise ValueError(f"{label} is not a regular file: {candidate}")
    if getattr(st_lstat, "st_size", 0) > max_bytes or getattr(st_pre, "st_size", 0) > max_bytes:
        raise ValueError(f"{label} exceeds maximum allowed size ({max_bytes} bytes): {candidate}")
    if chk_symlink(candidate) or chk_ancestor(candidate):
        raise ValueError(f"Unsafe symlink/reparse {label} refused: {candidate}")
    with open(candidate, "rb") as fh:
        st_fd = os.fstat(fh.fileno())
        if not stat.S_ISREG(getattr(st_fd, "st_mode", 0)):
            raise ValueError(f"{label} is not a regular file: {candidate}")
        fd_size = getattr(st_fd, "st_size", None)
        if fd_size is not None and fd_size > max_bytes:
            raise ValueError(f"{label} exceeds maximum allowed size ({max_bytes} bytes): {candidate}")
        l_dev = getattr(st_lstat, "st_dev", None)
        l_ino = getattr(st_lstat, "st_ino", None)
        f_dev = getattr(st_fd, "st_dev", None)
        f_ino = getattr(st_fd, "st_ino", None)
        if (
            l_dev is not None
            and l_ino is not None
            and f_dev is not None
            and f_ino is not None
            and (l_dev or l_ino or f_dev or f_ino)
            and (f_dev, f_ino) != (l_dev, l_ino)
        ):
            raise ValueError(f"{label} changed during read (TOCTOU mismatch): {candidate}")
        data = fh.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"{label} exceeds maximum allowed size ({max_bytes} bytes): {candidate}")
    try:
        return data.decode(encoding)
    except UnicodeDecodeError as exc:
        raise ValueError(f"{label} is not valid {encoding}: {candidate}") from exc
