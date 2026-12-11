"""Shared IP, secret, and PDB/Windows path privacy helpers for reverse_engineering_triage."""

from __future__ import annotations

import io
import ipaddress
import os
import re
import stat
from pathlib import Path
from typing import Any, Optional, Tuple
from urllib.parse import urlsplit

_LOCAL_NETS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)

_REPARSE_POINT_ATTR = 0x400

_IPV4_RE = re.compile(r"(?<!\d)(?<!\d\.)(\d{1,3}(?:\.\d{1,3}){3})(?!\d|\.\d)")
_BRACKETED_IPV6_RE = re.compile(
    r"\[((?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?:\.\d{1,3}){0,3}|::ffff:\d{1,3}(?:\.\d{1,3}){3})(?:%[A-Za-z0-9._-]+)?\]"
)
_IPV6_RE = re.compile(
    r"(?<![A-Za-z0-9:])"
    r"((?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?:\.\d{1,3}){0,3}|::ffff:\d{1,3}(?:\.\d{1,3}){3})"
    r"(?:%[A-Za-z0-9._-]+)?"
    r"(?![A-Za-z0-9:])"
)
_URL_RE = re.compile(
    r"\b((?:https?|ftps?|smb|socks4a?|socks5h?)://[^\s'\"<>(),\]\}]+)",
    re.IGNORECASE,
)
_URL_USERINFO_RE = re.compile(r"(?i)\b([a-z][a-z0-9+.-]{0,15}://)([^/\s@?#]+@)")
_NONNUMERIC_PORT_USERINFO_RE = re.compile(
    r"(?i)(nonnumeric port:\s*['\"]?)((?!\[REDACTED-SECRET\b|\[REDACTED\b)[^/'\"@\s]+@)"
)
_AUTH_HEADER_RE = re.compile(
    r"("
    r"\b(?:Proxy-)?Authorization[\"']?\s*:\s*[\"']?(?:(?:Bearer|Basic|Token|ApiKey|Api-Key)\s+)?"
    r"|\b(?:X-Goog-Api-Key|X-Api-Key|Api-Key|ApiKey|X-Auth-Token|X-CSRF-Token|X-XSRF-Token)[\"']?\s*:\s*[\"']?"
    r"|(?<!-)\bBearer\s+"
    r"|(?<=-)\bBearer\s+(?=(?-i:[A-Za-z0-9._~+/=-]*(?:[\d_~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,}))"
    r"|(?<!-)\b(?:Basic|Token|ApiKey|Api-Key)\s+(?=(?-i:[A-Za-z0-9._~+/=-]*(?:[\d_~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,}))"
    r")"
    r"(?!(?:Bearer|Basic|Token|ApiKey|Api-Key)\s+\[REDACTED(?:-SECRET)?\b|\[REDACTED(?:-SECRET)?\b)"
    r"([A-Za-z0-9._~+/=-]{4,})",
    re.IGNORECASE,
)
_KV_SECRET_KEYS = (
    r"x[-_]goog[-_]api[-_]key|x[-_]api[-_]key|x[-_]auth[-_]token|x[-_]csrf[-_]token|"
    r"x?[_-]?csrftoken|x?[_-]?xsrf[_-]?token|db[-_]?password|proxy[-_]pass(?:word)?|"
    r"smtp[-_]pass(?:word)?|api[-_]?key|apikey|client[_-]?secret|access[_-]?token|"
    r"refresh[_-]?token|auth[_-]?token|session[_-]?token|id[_-]?token|csrf[_-]?token|"
    r"private[_-]?key|secret[_-]?key|token|password|passwd|pwd|secret|auth"
)
_CLI_SECRET_RE = re.compile(
    r"("
    r"(?:^|(?<=[\s(\[{,;\"'=]))--?(?:" + _KV_SECRET_KEYS + r"|pass)\s*(?:=|\s+)\s*[\"']?"
    r"|(?<![A-Za-z0-9_-])(?:" + _KV_SECRET_KEYS + r")[\"']?\s*[:=]\s*[\"']?"
    r"|(?<=-)(?<!\bnon-)\b(?:" + _KV_SECRET_KEYS
    + r")[\"']?\s*[:=]\s*[\"']?(?=(?-i:[^\s\"'&,;\}\])]*(?:[\d_~+/=]|[a-z][A-Z]|[A-Z]{2,}[a-z0-9])|[A-Za-z0-9]{12,}))"
    r")"
    r"(?!\[REDACTED(?:-SECRET)?\b|(?:Bearer|Basic|Token|ApiKey|Api-Key)\s+\[REDACTED(?:-SECRET)?\b)([^\s&'\",;\}\])]+)",
    re.IGNORECASE,
)
_TOKEN_PREFIX_RE = re.compile(
    r"(?<![A-Za-z0-9_-])("
    r"github_pat_[A-Za-z0-9_]{12,}"
    r"|gh[pousr]_[A-Za-z0-9_]{12,}"
    r"|sk-(?:ant-|proj-|live-|test-)?[A-Za-z0-9_-]{12,}"
    r"|AIza[0-9A-Za-z_-]{16,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|SG\.(?:[A-Za-z0-9_-]{12,}(?:\.[A-Za-z0-9_-]+)?|[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,})"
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
    r"([A-Za-z]:[\\/]+Users[\\/]+)(?!Public(?:[\\/;\"'\}\]\),\s]|$)|Default(?:\s+User)?(?:[\\/;\"'\}\]\),\s]|$)|All Users(?:[\\/;\"'\}\]\),\s]|$)|<USER>(?:[\\/;\"'\}\]\),\s]|$)|\[REDACTED-USER\])([^\\/:*?\"<>|\r\n';\}\]\),\s]+)",
    re.IGNORECASE,
)
_LINUX_HOME_PATH_RE = re.compile(
    r"(/home/)(?!(?:<USER>|linuxbrew|\[REDACTED-USER\])(?:/|;|>|\]|\}|\)|\"|'|\s|$))([^/\s\\:'\"<>|;\r\n\}\]),]+)",
    re.IGNORECASE,
)


def is_local_ip(candidate: str) -> bool:
    """Return True if candidate parses as an explicitly allowed local/loopback/unspecified IP."""
    if not isinstance(candidate, str) or not candidate:
        return False
    clean = candidate.strip().strip("[]")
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
    if not isinstance(candidate, str) or not candidate:
        return False
    clean = candidate.strip().strip("[]")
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
    if "[REDACTED-IP]" in raw_url:
        return _URL_USERINFO_RE.sub(r"\1[REDACTED-SECRET]@", raw_url)
    try:
        parts = urlsplit(raw_url)
    except ValueError:
        return _URL_USERINFO_RE.sub(r"\1[REDACTED-SECRET]@", raw_url)

    scheme = parts.scheme
    host = parts.hostname or ""
    if host.lower() == "redacted-ip" and "[REDACTED-IP]" in raw_url:
        safe_host = "[REDACTED-IP]"
    elif host and is_public_ip(host):
        safe_host = "[REDACTED-IP]"
    elif host and ":" in host:
        safe_host = f"[{host}]"
    else:
        safe_host = host

    netloc = ""
    if safe_host:
        prefix = "[REDACTED-SECRET]@" if (parts.username or parts.password) else ""
        try:
            port_str = f":{parts.port}" if parts.port is not None else ""
        except ValueError:
            port_str = ""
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
    if text is None:
        return ""
    if not isinstance(text, str):
        text = str(text)
    if not text:
        return text
    cleaned = _URL_RE.sub(_sanitize_url_match, text)
    cleaned = _URL_USERINFO_RE.sub(r"\1[REDACTED-SECRET]@", cleaned)
    cleaned = _NONNUMERIC_PORT_USERINFO_RE.sub(r"\1[REDACTED-SECRET]@", cleaned)
    cleaned = _AUTH_HEADER_RE.sub(r"\1[REDACTED-SECRET]", cleaned)
    cleaned = _CLI_SECRET_RE.sub(r"\1[REDACTED-SECRET]", cleaned)
    cleaned = _TOKEN_PREFIX_RE.sub("[REDACTED-SECRET]", cleaned)
    cleaned = _WIN_USER_PATH_RE.sub(r"\1[REDACTED-USER]", cleaned)
    cleaned = _LINUX_HOME_PATH_RE.sub(r"\1[REDACTED-USER]", cleaned)

    def _sub_v6(match: re.Match[str]) -> str:
        full_tok = match.group(0)
        candidate = match.group(1)
        if candidate.count(":") < 2:
            return full_tok
        return "[REDACTED-IP]" if is_public_ip(candidate) else full_tok

    def _sub_v4(match: re.Match[str]) -> str:
        candidate = match.group(1)
        return "[REDACTED-IP]" if is_public_ip(candidate) else candidate

    cleaned = _BRACKETED_IPV6_RE.sub(_sub_v6, cleaned)
    cleaned = _IPV6_RE.sub(_sub_v6, cleaned)
    return _IPV4_RE.sub(_sub_v4, cleaned)


_MAX_TRIAGE_FILE_BYTES = 128 * 1024 * 1024
_UNSET = object()


def is_symlink_or_reparse(path: object) -> bool:
    """Return True if *path* is invalid, unreadable, or a symlink/NTFS junction (ignoring benign cloud-sync tags)."""
    try:
        s = os.fspath(path)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return True
    if not isinstance(s, str) or not s.strip() or any(ord(ch) < 32 or ord(ch) == 127 for ch in s):
        return True
    try:
        if os.path.islink(s):
            return True
        st = os.lstat(s)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    if stat.S_ISLNK(getattr(st, "st_mode", 0)):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    if attrs & _REPARSE_POINT_ATTR:
        tag = getattr(st, "st_reparse_tag", 0)
        if tag in (0, 0xA0000003, 0xA000000C):
            return True
    return False


def has_symlink_or_reparse_ancestor(path: object) -> bool:
    """Return True if *path* or any ancestor directory is a symlink or NTFS junction/symlink."""
    try:
        raw_path = os.fspath(path)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return True
    if not isinstance(raw_path, str) or not raw_path.strip() or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_path):
        return True
    try:
        cur = Path(os.path.abspath(raw_path))
    except (OSError, ValueError):
        return True
    for candidate in (cur, *cur.parents):
        if is_symlink_or_reparse(candidate):
            return True
    return False


def _validate_regular_lstat(
    file_path: object,
    *,
    label: str = "file",
    max_bytes: object = _UNSET,
) -> Tuple[Path, os.stat_result]:
    if not isinstance(file_path, (str, os.PathLike)):
        raise ValueError(f"Invalid empty {label} path.")
    raw_str = os.fspath(file_path)
    if not isinstance(raw_str, str) or not raw_str.strip():
        raise ValueError(f"Invalid empty {label} path.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_str):
        raise ValueError(f"Invalid control character in {label} path.")
    if has_symlink_or_reparse_ancestor(raw_str):
        raise ValueError(sanitize_binary_text(f"Refusing symlink/reparse {label} path: {raw_str}"))
    p = Path(raw_str)
    try:
        st = os.lstat(p)
    except FileNotFoundError as exc:
        raise FileNotFoundError(sanitize_binary_text(f"Target {label} not found: {raw_str}")) from exc
    st_mode = getattr(st, "st_mode", 0)
    if st_mode and stat.S_ISDIR(st_mode):
        raise FileNotFoundError(sanitize_binary_text(f"Target {label} not found: {raw_str}"))
    if st_mode and not stat.S_ISREG(st_mode):
        raise ValueError(sanitize_binary_text(f"Refusing non-regular {label} path: {raw_str}"))
    effective_max = _MAX_TRIAGE_FILE_BYTES if max_bytes is _UNSET else max_bytes
    if (
        not isinstance(effective_max, bool)
        and isinstance(effective_max, int)
        and effective_max > 0
        and getattr(st, "st_size", 0) > effective_max
    ):
        raise ValueError(
            sanitize_binary_text(f"Target {label} exceeds maximum triage size ({effective_max} bytes): {raw_str}")
        )
    return p, st


def validate_safe_binary_path(
    file_path: object,
    *,
    label: str = "file",
    max_bytes: object = _UNSET,
) -> Path:
    """Validate non-empty binary input path against control characters, symlinks, NTFS junctions, and size caps."""
    p, _ = _validate_regular_lstat(file_path, label=label, max_bytes=max_bytes)
    return p


def _verify_open_regular_fd(
    fh: Any,
    pre_stat: Optional[os.stat_result],
    raw_label_path: str,
    *,
    label: str,
) -> Optional[os.stat_result]:
    fileno_fn = getattr(fh, "fileno", None)
    if not callable(fileno_fn):
        return None
    try:
        fd = fileno_fn()
    except io.UnsupportedOperation:
        return None
    if not isinstance(fd, int) or isinstance(fd, bool):
        return None
    fst = os.fstat(fd)
    fst_mode = getattr(fst, "st_mode", 0)
    if fst_mode and not stat.S_ISREG(fst_mode):
        raise ValueError(sanitize_binary_text(f"Refusing non-regular {label} path: {raw_label_path}"))
    if pre_stat is not None:
        pre_ino = getattr(pre_stat, "st_ino", 0)
        fst_ino = getattr(fst, "st_ino", 0)
        pre_dev = getattr(pre_stat, "st_dev", 0)
        fst_dev = getattr(fst, "st_dev", 0)
        if pre_ino and fst_ino and (pre_ino != fst_ino or pre_dev != fst_dev):
            raise ValueError(
                sanitize_binary_text(f"Refusing {label} modified concurrently during open: {raw_label_path}")
            )
    return fst


def read_safe_binary_bytes(
    file_path: object,
    *,
    label: str = "file",
    max_bytes: object = _UNSET,
) -> Tuple[Path, bytes]:
    """Validate binary path and read bytes with dual lstat/fstat S_ISREG and TOCTOU size enforcement."""
    p, pre_stat = _validate_regular_lstat(file_path, label=label, max_bytes=max_bytes)
    effective_max = _MAX_TRIAGE_FILE_BYTES if max_bytes is _UNSET else max_bytes
    if has_symlink_or_reparse_ancestor(p):
        raise ValueError(sanitize_binary_text(f"Refusing symlink/reparse {label} path: {file_path}"))
    with open(p, "rb") as fh:
        fst = _verify_open_regular_fd(fh, pre_stat, str(file_path), label=label)
        if (
            fst is not None
            and not isinstance(effective_max, bool)
            and isinstance(effective_max, int)
            and effective_max > 0
            and getattr(fst, "st_size", 0) > effective_max
        ):
            raise ValueError(
                sanitize_binary_text(f"Target {label} exceeds maximum triage size ({effective_max} bytes): {file_path}")
            )
        if not isinstance(effective_max, bool) and isinstance(effective_max, int) and effective_max > 0:
            raw = fh.read(effective_max + 1)
            if len(raw) > effective_max:
                raise ValueError(
                    sanitize_binary_text(f"Target {label} exceeds maximum triage size ({effective_max} bytes): {file_path}")
                )
            return p, raw
        return p, fh.read()
