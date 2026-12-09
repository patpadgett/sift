"""Read-only analysis tools exposed to the sift agent.

Each tool is a real Python function with a JSON Schema. The agent loop calls the
functions through :class:`ToolRunner`, which binds the parsed log and the
runbook directory. Nothing in this module executes shell commands or writes
files.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from .models import LogLine
from .parsing import to_iso
from .paths import default_runbook_dir

_ERROR_LEVELS = frozenset({"ERROR", "CRITICAL", "FATAL"})

_ERROR_PHRASES = (
    "OUT OF MEMORY",
    "OUTOFMEMORY",
    "NO SPACE LEFT ON DEVICE",
    "CONNECTION REFUSED",
    "CERTIFICATE HAS EXPIRED",
    "HAS EXPIRED",
    "FATAL ERROR",
    "TOO MANY OPEN FILES",
    "SEGMENTATION FAULT",
    " 502 ",
    " 503 ",
    " 504 ",
)

_LEVEL_RANK = {
    "DEBUG": 10,
    "INFO": 20,
    "WARNING": 30,
    "ERROR": 40,
    "CRITICAL": 50,
    "FATAL": 60,
}

_STOPWORDS = frozenset(
    {
        "a",
        "an",
        "and",
        "are",
        "as",
        "at",
        "be",
        "by",
        "for",
        "from",
        "how",
        "i",
        "if",
        "in",
        "is",
        "it",
        "me",
        "my",
        "of",
        "on",
        "or",
        "please",
        "section",
        "should",
        "the",
        "to",
        "what",
        "when",
        "where",
        "which",
        "who",
        "why",
        "with",
    }
)


def _is_error(line: LogLine) -> bool:
    if line.level in _ERROR_LEVELS:
        return True
    upper = line.message.upper()
    return any(phrase in upper for phrase in _ERROR_PHRASES)


def _normalize_message(message: str) -> str:
    """Collapse volatile values so repeated failures group into one finding."""

    text = re.sub(
        r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
        "<UUID>",
        message,
        flags=re.IGNORECASE,
    )
    text = re.sub(r"\b0x[0-9a-f]+\b", "<HEX>", text, flags=re.IGNORECASE)
    text = re.sub(r"\b\d+\b", "<NUM>", text)
    return re.sub(r"\s+", " ", text).strip()


def _sort_key(line: LogLine) -> tuple[int, datetime, int]:
    if line.ts is None:
        return (1, datetime.max.replace(tzinfo=UTC), line.index)
    return (0, line.ts, line.index)


def extract_errors(
    window: Sequence[LogLine] | None = None, *, limit: int = 200
) -> dict[str, Any]:
    """Return distinct error/fatal lines with counts and first/last timestamps."""

    lines = list(window) if window is not None else []
    matched = sorted((line for line in lines if _is_error(line)), key=lambda line: line.index)
    groups: dict[str, list[LogLine]] = {}
    for line in matched:
        groups.setdefault(_normalize_message(line.message), []).append(line)

    errors: list[dict[str, Any]] = []
    for normalized, group in groups.items():
        ordered = sorted(group, key=lambda line: line.index)
        errors.append(
            {
                "level": max(
                    (line.level for line in ordered), key=_LEVEL_RANK.get, default="ERROR"
                ),
                "message": normalized,
                "count": len(ordered),
                "first_seen": to_iso(ordered[0].ts),
                "last_seen": to_iso(ordered[-1].ts),
                "examples": [line.raw for line in ordered[:3]],
            }
        )

    errors.sort(key=lambda item: (-item["count"], item["first_seen"] or ""))
    return {
        "total_errors": len(matched),
        "distinct_count": len(errors),
        "errors": errors[:limit],
        "lines": [line.raw for line in matched[:limit]],
        "truncated": len(matched) > limit,
    }


def correlate(
    keyword: str, window: Sequence[LogLine] | None = None, *, limit: int = 500
) -> dict[str, Any]:
    """Return all lines mentioning *keyword*, in time order."""

    term = keyword.strip()
    if not term:
        return {
            "keyword": term,
            "count": 0,
            "lines": [],
            "error": "keyword must not be empty",
        }

    lines = list(window) if window is not None else []
    needle = term.lower()
    matched = sorted(
        (line for line in lines if needle in line.raw.lower()),
        key=_sort_key,
    )
    return {
        "keyword": term,
        "count": len(matched),
        "lines": [
            {
                "timestamp": to_iso(line.ts),
                "raw": line.raw,
                "level": line.level,
                "service": line.service,
            }
            for line in matched[:limit]
        ],
        "truncated": len(matched) > limit,
        "first_seen": to_iso(matched[0].ts) if matched else None,
        "last_seen": to_iso(matched[-1].ts) if matched else None,
    }


def _bucket_size(span_minutes: int) -> tuple[str, timedelta]:
    if span_minutes <= 24 * 60:
        return "minute", timedelta(minutes=1)
    return "5min", timedelta(minutes=5)


def summarize_timeline(window: Sequence[LogLine] | None = None) -> dict[str, Any]:
    """Return minute-by-minute (or 5-minute) event density for the log."""

    lines = list(window) if window is not None else []
    if not lines:
        return {"buckets": [], "total_lines": 0, "note": "no log lines"}

    timed = sorted(
        (line for line in lines if line.ts is not None),
        key=_sort_key,
    )
    if not timed:
        return {
            "buckets": [],
            "total_lines": len(lines),
            "note": "no timestamps found; cannot build a timeline",
        }

    start = timed[0].ts.replace(second=0, microsecond=0)
    end = timed[-1].ts.replace(second=0, microsecond=0)
    span_minutes = int((end - start).total_seconds() // 60)
    bucket_name, delta = _bucket_size(span_minutes)
    bucket_minutes = int(delta.total_seconds() // 60)
    if bucket_minutes == 1:
        bucket_start = start
    else:
        bucket_start = start.replace(
            minute=(start.minute // bucket_minutes) * bucket_minutes,
            second=0,
            microsecond=0,
        )

    buckets: dict[datetime, dict[str, Any]] = {}
    current = bucket_start
    while current <= end:
        buckets[current] = {
            "minute": to_iso(current),
            "total": 0,
            "errors": 0,
            "warnings": 0,
            "info": 0,
        }
        current += delta

    for line in timed:
        minute = line.ts.replace(
            minute=(line.ts.minute // bucket_minutes) * bucket_minutes,
            second=0,
            microsecond=0,
        )
        bucket = buckets[minute]
        bucket["total"] += 1
        if line.level in _ERROR_LEVELS:
            bucket["errors"] += 1
        elif line.level == "WARNING":
            bucket["warnings"] += 1
        else:
            bucket["info"] += 1

    bucket_list = list(buckets.values())
    peak = max(bucket_list, key=lambda item: (item["errors"], item["total"]))
    peak_errors = max(
        (item for item in bucket_list if item["errors"] > 0),
        key=lambda item: (item["errors"], item["total"]),
        default=None,
    )
    return {
        "bucket": bucket_name,
        "start": to_iso(timed[0].ts),
        "end": to_iso(timed[-1].ts),
        "total_lines": len(lines),
        "buckets": bucket_list,
        "peak_minute": peak["minute"],
        "peak_error_minute": peak_errors["minute"] if peak_errors is not None else None,
    }


def _markdown_sections(text: str) -> list[dict[str, Any]]:
    """Split a markdown document into heading sections with their body text."""

    sections: list[dict[str, Any]] = []
    heading: str | None = None
    level = 0
    body: list[str] = []

    for line in text.splitlines():
        heading_match = re.match(r"^(#{1,6})\s+(.*?)\s*#*\s*$", line)
        if heading_match is not None:
            if heading is not None:
                sections.append(
                    {"heading": heading, "level": level, "body": "\n".join(body).strip()}
                )
            heading = heading_match.group(2).strip()
            level = len(heading_match.group(1))
            body = []
        else:
            body.append(line)

    if heading is not None:
        sections.append({"heading": heading, "level": level, "body": "\n".join(body).strip()})
    else:
        sections.append({"heading": "", "level": 0, "body": text.strip()})
    return sections


def _terms(topic: str) -> list[str]:
    words = re.findall(r"[a-z0-9]+", topic.lower())
    return [word for word in words if word not in _STOPWORDS and len(word) > 1]


def lookup_runbook(
    topic: str, runbook_dir: Path | str | None = None
) -> dict[str, Any]:
    """Search local markdown runbooks by keyword and heading match."""

    directory = Path(runbook_dir) if runbook_dir is not None else default_runbook_dir()
    terms = _terms(topic)
    if not directory.is_dir():
        return {
            "topic": topic,
            "found": False,
            "runbook": None,
            "sections": [],
            "error": f"runbook directory not found: {directory}",
        }

    if not terms:
        terms = [topic.strip().lower()] if topic.strip() else []

    best: tuple[int, Path, list[dict[str, Any]], list[tuple[int, dict[str, Any]]]] | None = None

    for path in sorted(directory.glob("*.md")):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        sections = _markdown_sections(text)
        filename = path.stem.lower().replace("-", " ").replace("_", " ")
        file_score = 0
        if terms:
            if all(term in filename for term in terms):
                file_score += 10
            elif any(term in filename for term in terms):
                file_score += 5

        scored: list[tuple[int, dict[str, Any]]] = []
        for section in sections:
            heading = section["heading"].lower()
            body = section["body"].lower()
            score = 0
            for term in terms:
                if term in heading:
                    score += 4
                if term in body:
                    score += 1
            if score:
                scored.append((score, section))

        total = file_score + sum(score for score, _ in scored)
        if best is None or total > best[0]:
            best = (total, path, sections, scored)

    if best is None or best[0] <= 0:
        return {
            "topic": topic,
            "found": False,
            "runbook": None,
            "sections": [],
            "message": f"No runbook matched topic {topic!r}",
        }

    _, path, sections, scored = best
    if scored:
        with_body = [
            (score, section)
            for score, section in scored
            if section["body"] and section["level"] >= 2
        ]
        pool = with_body or scored
        selected = [section for _, section in sorted(pool, key=lambda item: -item[0])[:6]]
        heading_terms = any(
            any(term in section["heading"].lower() for term in terms) for _, section in pool
        )
        match = "heading" if heading_terms else "body"
    else:
        selected = sections
        match = "document"

    return {
        "topic": topic,
        "found": True,
        "runbook": path.name,
        "match": match,
        "sections": selected,
        "section_names": [section["heading"] for section in selected],
    }


TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "name": "extract_errors",
        "description": (
            "Return distinct error and fatal lines in the current log window, with counts, "
            "first/last timestamps, and verbatim examples."
        ),
        "input_schema": {
            "type": "object",
            "properties": {},
            "required": [],
            "additionalProperties": False,
        },
    },
    {
        "name": "correlate",
        "description": (
            "Return every log line mentioning a service, host, or component, in time order. "
            "Use this to trace one component through the incident."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "keyword": {
                    "type": "string",
                    "description": "Service, host, or component name to match case-insensitively.",
                }
            },
            "required": ["keyword"],
            "additionalProperties": False,
        },
    },
    {
        "name": "lookup_runbook",
        "description": (
            "Search the local markdown runbook directory by keyword and heading and return "
            "the most relevant sections. Runbooks are advisory; sift never executes them."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "topic": {
                    "type": "string",
                    "description": "Symptom, component, or procedure to search for, e.g. 'OOM JVM heap'.",
                }
            },
            "required": ["topic"],
            "additionalProperties": False,
        },
    },
    {
        "name": "summarize_timeline",
        "description": (
            "Return minute-by-minute event density so the agent can locate where the "
            "incident starts and how error volume changes over time."
        ),
        "input_schema": {
            "type": "object",
            "properties": {},
            "required": [],
            "additionalProperties": False,
        },
    },
]

TOOL_NAMES = tuple(schema["name"] for schema in TOOL_SCHEMAS)


class ToolRunner:
    """Bind parsed log lines and a runbook directory to the tool functions."""

    def __init__(
        self,
        lines: Sequence[LogLine],
        runbook_dir: Path | str | None = None,
    ) -> None:
        self.lines = list(lines)
        self.runbook_dir = Path(runbook_dir) if runbook_dir is not None else default_runbook_dir()

    def extract_errors(self, window: Sequence[LogLine] | None = None) -> dict[str, Any]:
        return extract_errors(self.lines if window is None else window)

    def correlate(self, keyword: str) -> dict[str, Any]:
        return correlate(keyword, self.lines)

    def summarize_timeline(self) -> dict[str, Any]:
        return summarize_timeline(self.lines)

    def lookup_runbook(self, topic: str) -> dict[str, Any]:
        return lookup_runbook(topic, self.runbook_dir)

    def execute(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        """Execute a tool by name, returning a JSON-serializable result."""

        arguments = arguments or {}
        try:
            if name == "extract_errors":
                return self.extract_errors()
            if name == "correlate":
                return self.correlate(str(arguments.get("keyword", "")))
            if name == "summarize_timeline":
                return self.summarize_timeline()
            if name == "lookup_runbook":
                return self.lookup_runbook(str(arguments.get("topic", "")))
            return {"error": f"unknown tool: {name}"}
        except Exception as exc:  # keep the agent loop alive on bad tool input
            return {"error": f"tool {name} failed: {exc}"}