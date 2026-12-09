"""Core data types shared across the sift package."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal

Severity = Literal["P1", "P2", "P3", "P4"]
VALID_SEVERITIES = ("P1", "P2", "P3", "P4")


@dataclass(frozen=True)
class LogLine:
    """One parsed log record. ``raw`` is the original, already-redacted line."""

    index: int
    ts: datetime | None
    level: str
    service: str
    message: str
    raw: str
    host: str = ""
    pid: int | None = None


@dataclass(frozen=True)
class ToolCall:
    """A model-requested tool invocation."""

    id: str
    name: str
    arguments: dict[str, Any]


@dataclass
class Completion:
    """The result of one provider completion."""

    text: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    stop_reason: str = "stop"


@dataclass
class Message:
    """A chat message. Tool results use ``role="tool"`` with ``name`` set."""

    role: Literal["system", "user", "assistant", "tool"]
    content: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    tool_call_id: str | None = None
    name: str | None = None


@dataclass
class Report:
    """The structured incident report returned by sift."""

    severity: str
    summary: str
    likely_cause: str
    evidence: list[str]
    suggested_steps: list[str]
    confidence: float
    tools_used: list[str]

    def __post_init__(self) -> None:
        self.severity = str(self.severity).upper()
        if self.severity not in VALID_SEVERITIES:
            raise ValueError(f"severity must be one of {VALID_SEVERITIES}, got {self.severity!r}")

        self.summary = str(self.summary).strip()
        self.likely_cause = str(self.likely_cause).strip()

        if isinstance(self.evidence, str):
            self.evidence = [line for line in self.evidence.splitlines() if line.strip()]
        else:
            self.evidence = [str(line) for line in self.evidence if str(line).strip()]

        if isinstance(self.suggested_steps, str):
            self.suggested_steps = [
                line.strip() for line in self.suggested_steps.splitlines() if line.strip()
            ]
        else:
            self.suggested_steps = [str(step) for step in self.suggested_steps if str(step).strip()]

        try:
            self.confidence = float(self.confidence)
        except (TypeError, ValueError) as exc:
            raise ValueError("confidence must be a number between 0 and 1") from exc
        self.confidence = min(1.0, max(0.0, self.confidence))

        self.tools_used = list(dict.fromkeys(str(tool) for tool in self.tools_used))

        if not self.summary:
            raise ValueError("summary must not be empty")
        if not self.likely_cause:
            raise ValueError("likely_cause must not be empty")
        if not self.evidence:
            raise ValueError("evidence must contain at least one log line")
        if not self.suggested_steps:
            raise ValueError("suggested_steps must contain at least one step")

    def to_dict(self) -> dict[str, Any]:
        """Return the JSON-safe report structure with the required keys."""

        return {
            "severity": self.severity,
            "summary": self.summary,
            "likely_cause": self.likely_cause,
            "evidence": list(self.evidence),
            "suggested_steps": list(self.suggested_steps),
            "confidence": self.confidence,
            "tools_used": list(self.tools_used),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Report:
        """Build a report from a mapping, tolerating common shape differences."""

        evidence = data.get("evidence") or []
        if isinstance(evidence, str):
            evidence = [line for line in evidence.splitlines() if line.strip()]
        elif isinstance(evidence, list):
            cleaned: list[str] = []
            for item in evidence:
                if isinstance(item, str):
                    cleaned.append(item)
                elif isinstance(item, dict):
                    text = item.get("raw") or item.get("line") or item.get("message") or ""
                    cleaned.append(str(text))
                else:
                    cleaned.append(str(item))
            evidence = [line for line in cleaned if line.strip()]

        steps = data.get("suggested_steps") or []
        if isinstance(steps, str):
            steps = [line.strip() for line in steps.splitlines() if line.strip()]

        tools_used = data.get("tools_used") or []
        if isinstance(tools_used, str):
            tools_used = [tools_used]
        else:
            tools_used = list(tools_used)

        try:
            confidence = float(data.get("confidence", 0.0))
        except (TypeError, ValueError):
            confidence = 0.0

        return cls(
            severity=str(data.get("severity", "P3")),
            summary=str(data.get("summary", "")),
            likely_cause=str(data.get("likely_cause", "")),
            evidence=evidence,
            suggested_steps=steps,
            confidence=confidence,
            tools_used=tools_used,
        )