"""Shared IP, secret, and PDB/Windows path privacy helpers for reverse_engineering_triage."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit

_LOCAL_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)

_IPV4_RE = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
_IPV6_RE = re.compile(
    r"(?<![A-Za-z0-9:])"
    r"((?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?:\.\d{1,3}){0,3}|::ffff:\d{1,3}(?:\.\d{1,3}){3})"
    r"(?![A-Za-z0-9:])"
)
_URL_RE = re.compile(
    r"\b((?:https?|ftps?|smb|socks4a?|socks5h?)://[^\s'\"<>]+)",
    re.IGNORECASE,
)
_URL_USERINFO_RE = re.compile(r"(?i)\b([a-z][a-z0-9+.-]{0,15}://)([^/\s@?#]+@)")
_AUTH_HEADER_RE = re.compile(
    r"("
    r"\b(?:Proxy-)?Authorization[\"']?\s*:\s*[\"']?(?:(?:Bearer|Basic|Token|ApiKey|Api-Key)\s+)?"
    r"|\b(?:X-Goog-Api-Key|X-Api-Key|Api-Key)[\"']?\s*:\s*[\"']?"
    r"|\bBearer\s+"
    r"|\b(?:Basic|Token)\s+(?=(?-i:[A-Za-z0-9._~+/=-]*(?:[\d_~+/=-]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,}))"
    r")"
    r"(?!(?:Bearer|Basic|Token|ApiKey|Api-Key)\s+\[REDACTED\b|\[REDACTED\b)"
    r"([A-Za-z0-9._~+/=-]{4,})",
    re.IGNORECASE,
)
_CLI_SECRET_RE = re.compile(
    r"("
    r"--?(?:x[-_]goog[-_]api[-_]key|x[-_]api[-_]key|api[-_]?key|apikey|client[_-]?secret|access[_-]?token|refresh[_-]?token|auth[_-]?token|secret[_-]?key|token|password|passwd|pwd|pass|secret)\s*(?:=|\s+)\s*[\"']?"
    r"|\b(?:x[-_]goog[-_]api[-_]key|x[-_]api[-_]key|api[-_]?key|apikey|client[_-]?secret|access[_-]?token|refresh[_-]?token|auth[_-]?token|secret[_-]?key|token|password|passwd|pwd|pass|secret)[\"']?\s*[:=]\s*[\"']?"
    r")"
    r"(?!\[REDACTED\b)([^\s'\",;\]]+)",
    re.IGNORECASE,
)
_TOKEN_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9_-])("
    r"github_pat_[A-Za-z0-9_]{12,}"
    r"|gh[pousr]_[A-Za-z0-9_]{12,}"
    r"|sk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{12,}"
    r"|AIza[0-9A-Za-z_-]{16,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|SG\.[A-Za-z0-9_-]{12,}(?:\.[A-Za-z0-9_-]{4,})?"
    r"|xox[baprs]-[A-Za-z0-9-]{12,}"
    r"|gsk_[A-Za-z0-9_-]{12,}"
    r"|pplx-[A-Za-z0-9_-]{12,}"
    r"|nvapi-[A-Za-z0-9_-]{12,}"
    r"|hf_[A-Za-z0-9_-]{12,}"
    r"|csk-[A-Za-z0-9_-]{12,}"
    r"|AQ\.[A-Za-z0-9_-]{12,}"
    r")"
)
_WIN_USER_PATH_RE = re.compile(
    r"([A-Za-z]:[\\/]+Users[\\/]+)(?!Public(?:[\\/;]|$)|Default(?:\s+User)?(?:[\\/;]|$)|All Users(?:[\\/;]|$)|<USER>(?:[\\/;]|$)|\[REDACTED-USER\])([^\\/:*?\"<>|\r\n';]+)",
    re.IGNORECASE,
)
_LINUX_HOME_PATH_RE = re.compile(
    r"(/home/)(?!(?:<USER>|linuxbrew|\[REDACTED-USER\])(?:/|;|>|$))([^/\s\\:'\"<>|;\r\n]+)",
    re.IGNORECASE,
)


def is_local_ip(candidate: str) -> bool:
    """Return True if candidate parses as an explicitly allowed local/loopback/unspecified IP."""
    clean = candidate.strip()
    if "%" in clean:
        clean = clean.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError:
        return False
    mapped = getattr(addr, "ipv4_mapped", None)
    if mapped is not None:
        addr = mapped
    if addr.is_unspecified:
        return True
    return any(addr in net for net in _LOCAL_NETS)


def is_public_ip(candidate: str) -> bool:
    """Return True if candidate parses as a valid non-local IPv4 or IPv6 address."""
    clean = candidate.strip()
    if "%" in clean:
        clean = clean.split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError:
        return False
    mapped = getattr(addr, "ipv4_mapped", None)
    if mapped is not None:
        addr = mapped
    if addr.is_unspecified:
        return False
    return not any(addr in net for net in _LOCAL_NETS)


def _sanitize_url_match(match: re.Match[str]) -> str:
    raw_url = match.group(1)
    try:
        parts = urlsplit(raw_url)
    except ValueError:
        return _URL_USERINFO_RE.sub(r"\1[REDACTED-SECRET]@", raw_url)

    scheme = parts.scheme
    host = parts.hostname or ""
    if host and is_public_ip(host):
        safe_host = "[REDACTED-IP]"
    elif host and ":" in host:
        safe_host = f"[{host}]"
    else:
        safe_host = host

    netloc = ""
    if safe_host:
        prefix = "[REDACTED-SECRET]@" if (parts.username or parts.password) else ""
        port_str = f":{parts.port}" if parts.port is not None else ""
        netloc = f"{prefix}{safe_host}{port_str}"
    elif parts.netloc:
        netloc = _URL_USERINFO_RE.sub("[REDACTED-SECRET]@", parts.netloc)

    out = f"{scheme}://{netloc}{parts.path}"
    if parts.query:
        out += f"?{parts.query}"
    if parts.fragment:
        out += f"#{parts.fragment}"
    return out


def sanitize_binary_text(text: str) -> str:
    """Idempotently scrub URL auth, API/Git/SMTP tokens, Windows/Linux user paths, and public IPs."""
    if not text:
        return text
    cleaned = _URL_RE.sub(_sanitize_url_match, text)
    cleaned = _URL_USERINFO_RE.sub(r"\1[REDACTED-SECRET]@", cleaned)
    cleaned = _AUTH_HEADER_RE.sub(r"\1[REDACTED-SECRET]", cleaned)
    cleaned = _CLI_SECRET_RE.sub(r"\1[REDACTED-SECRET]", cleaned)
    cleaned = _TOKEN_PREFIX_RE.sub("[REDACTED-SECRET]", cleaned)
    cleaned = _WIN_USER_PATH_RE.sub(r"\1[REDACTED-USER]", cleaned)
    cleaned = _LINUX_HOME_PATH_RE.sub(r"\1[REDACTED-USER]", cleaned)

    def _sub_v6(match: re.Match[str]) -> str:
        candidate = match.group(1)
        if candidate.count(":") < 2:
            return candidate
        return "[REDACTED-IP]" if is_public_ip(candidate) else candidate

    def _sub_v4(match: re.Match[str]) -> str:
        candidate = match.group(1)
        return "[REDACTED-IP]" if is_public_ip(candidate) else candidate

    cleaned = _IPV6_RE.sub(_sub_v6, cleaned)
    return _IPV4_RE.sub(_sub_v4, cleaned)
