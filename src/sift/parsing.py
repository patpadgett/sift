"""Parse common Linux log formats into structured :class:`LogLine` objects.

The parser is deliberately tolerant: it understands ISO-8601 timestamps with an
optional host/service/pid prefix, traditional syslog timestamps, and plain
lines. Unparseable lines are kept as evidence with a ``None`` timestamp rather
than dropped, because dropping lines during triage is how incidents get missed.
"""

from __future__ import annotations

import re
from datetime import UTC, datetime

from .models import LogLine

_MONTHS = {
    "Jan": 1,
    "Feb": 2,
    "Mar": 3,
    "Apr": 4,
    "May": 5,
    "Jun": 6,
    "Jul": 7,
    "Aug": 8,
    "Sep": 9,
    "Oct": 10,
    "Nov": 11,
    "Dec": 12,
}

_ISO_TIMESTAMP = (
    r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?"
)

_ISO_FULL_RE = re.compile(
    rf"^(?P<ts>{_ISO_TIMESTAMP})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<service>[^\s:\[\]]+)(?:\[(?P<pid>\d+)\])?:\s?"
    r"(?P<msg>.*)$"
)

_ISO_RE = re.compile(rf"^(?P<ts>{_ISO_TIMESTAMP})")

_SYSLOG_RE = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<service>[^\s:\[\]]+)(?:\[(?P<pid>\d+)\])?:\s?"
    r"(?P<msg>.*)$"
)

_LEVEL_RE = re.compile(
    r"^\s*(?P<level>FATAL|CRITICAL|ERROR|WARN|WARNING|INFO|DEBUG|TRACE)\b[:\-]?\s?",
    re.IGNORECASE,
)

_ERROR_LEVEL_RE = re.compile(r"\[(?:error|crit|alert|emerg)\]", re.IGNORECASE)

_ERROR_PHRASES = (
    "OUT OF MEMORY",
    "OUTOFMEMORY",
    "FATAL ERROR",
    "NO SPACE LEFT ON DEVICE",
    "CONNECTION REFUSED",
    "CERTIFICATE HAS EXPIRED",
    "HAS EXPIRED",
    "SSL_DO_HANDSHAKE",
    "TOO MANY OPEN FILES",
    "SEGMENTATION FAULT",
    " 502 ",
    " 503 ",
    " 504 ",
)

_LEVEL_WORDS = frozenset({"FATAL", "CRITICAL", "ERROR", "WARN", "WARNING", "INFO", "DEBUG", "TRACE"})

_SERVICE_PREFIX_RE = re.compile(
    r"^(?P<service>[^\s:\[\]]+)(?:\[(?P<pid>\d+)\])?:\s?(?P<msg>.*)$"
)

_HOST_SERVICE_RE = re.compile(
    r"^(?P<host>\S+)\s+(?P<service>[^\s:\[\]]+)(?:\[(?P<pid>\d+)\])?:\s?(?P<msg>.*)$"
)


def _parse_timestamp(value: str) -> datetime | None:
    """Parse an ISO-8601 timestamp and normalize it to aware UTC."""

    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    text = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", text)
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _parse_syslog_timestamp(value: str) -> datetime | None:
    match = re.match(
        r"([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})", value.strip()
    )
    if match is None:
        return None
    month = _MONTHS.get(match.group(1))
    if month is None:
        return None
    day = int(match.group(2))
    clock = match.group(3)
    now = datetime.now(UTC)
    for year in (now.year, now.year - 1):
        parsed = _parse_timestamp(f"{year}-{month:02d}-{day:02d}T{clock}")
        if parsed is not None and (parsed - now).days <= 180:
            return parsed
    return None


def _strip_level(text: str) -> str:
    """Remove a leading level token so ``message`` contains the payload."""

    match = _LEVEL_RE.match(text)
    if match is not None:
        return text[match.end() :].strip()
    return text


def _detect_level(text: str) -> str:
    """Detect a log level, falling back to error phrases and finally INFO."""

    stripped = text.strip()
    match = _LEVEL_RE.match(stripped)
    if match is not None:
        level = match.group("level").upper()
        return "WARNING" if level == "WARN" else level
    if _ERROR_LEVEL_RE.search(stripped):
        return "ERROR"
    upper = stripped.upper()
    if any(phrase in upper for phrase in _ERROR_PHRASES):
        return "ERROR"
    return "INFO"


def _split_service(raw: str) -> tuple[str, str, int | None]:
    match = _SERVICE_PREFIX_RE.match(raw)
    if match is None:
        return "", raw, None
    service = match.group("service")
    if service.upper() in _LEVEL_WORDS:
        return "", raw, None
    pid = int(match.group("pid")) if match.group("pid") is not None else None
    return service, match.group("msg"), pid


def _parse_line(raw: str, index: int) -> LogLine:
    full = _ISO_FULL_RE.match(raw)
    if full is not None:
        return LogLine(
            index=index,
            ts=_parse_timestamp(full.group("ts")),
            level=_detect_level(full.group("msg")),
            service=full.group("service"),
            message=_strip_level(full.group("msg")),
            raw=raw,
            host=full.group("host"),
            pid=int(full.group("pid")) if full.group("pid") is not None else None,
        )

    iso = _ISO_RE.match(raw)
    if iso is not None:
        ts = _parse_timestamp(iso.group("ts"))
        rest = raw[iso.end() :].lstrip()
        nested = _HOST_SERVICE_RE.match(rest)
        if nested is not None:
            return LogLine(
                index=index,
                ts=ts,
                level=_detect_level(nested.group("msg")),
                service=nested.group("service"),
                message=_strip_level(nested.group("msg")),
                raw=raw,
                host=nested.group("host"),
                pid=int(nested.group("pid")) if nested.group("pid") is not None else None,
            )
        return LogLine(
            index=index,
            ts=ts,
            level=_detect_level(rest),
            service="",
            message=_strip_level(rest),
            raw=raw,
        )

    syslog = _SYSLOG_RE.match(raw)
    if syslog is not None:
        return LogLine(
            index=index,
            ts=_parse_syslog_timestamp(syslog.group("ts")),
            level=_detect_level(syslog.group("msg")),
            service=syslog.group("service"),
            message=_strip_level(syslog.group("msg")),
            raw=raw,
            host=syslog.group("host"),
            pid=int(syslog.group("pid")) if syslog.group("pid") is not None else None,
        )

    service, message, pid = _split_service(raw)
    return LogLine(
        index=index,
        ts=None,
        level=_detect_level(message),
        service=service,
        message=_strip_level(message),
        raw=raw,
        pid=pid,
    )


def parse_log(text: str) -> list[LogLine]:
    """Parse log text into lines, preserving order and original text."""

    parsed: list[LogLine] = []
    for index, raw in enumerate(text.splitlines()):
        if not raw.strip():
            continue
        parsed.append(_parse_line(raw, index))
    return parsed


def to_iso(value: datetime | None) -> str | None:
    """Format a timestamp as UTC ISO-8601 with a trailing ``Z``."""

    if value is None:
        return None
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")
