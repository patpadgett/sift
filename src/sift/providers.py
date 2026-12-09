"""LLM providers for sift.

The mock provider is a deterministic, offline stand-in that follows a scripted
tool-use sequence for the bundled samples. The Anthropic provider uses the
official SDK when it is installed and otherwise falls back to raw HTTPS with
httpx, which is an optional dependency.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Sequence
from typing import Any, Protocol

from .models import Completion, Message, ToolCall
from .parsing import parse_log
from .tools import TOOL_SCHEMAS


class ProviderError(RuntimeError):
    """Raised when a provider cannot produce a completion."""


class Provider(Protocol):
    """Minimal interface implemented by every LLM backend."""

    def complete(
        self,
        messages: Sequence[Message],
        tools: Sequence[dict[str, Any]] | None = None,
    ) -> Completion:
        """Return one model completion, including any tool calls."""


def _user_text(messages: Sequence[Message]) -> str:
    for message in reversed(messages):
        if message.role == "user" and message.content:
            return message.content
    return ""


def detect_sample(text: str) -> str:
    """Return the bundled sample key that best matches *text*, else 'generic'."""

    lower = text.lower()
    if "out of memory" in lower or "oom-killer" in lower or "java.lang.outofmemoryerror" in lower:
        return "oom"
    if "certificate has expired" in lower or "ssl_do_handshake" in lower:
        return "tls"
    if "no space left on device" in lower or "pg_wal" in lower or "wal write" in lower:
        return "disk"
    return "generic"


_MOCK_SCRIPTS: dict[str, list[tuple[str, dict[str, Any]]]] = {
    "oom": [
        ("summarize_timeline", {}),
        ("extract_errors", {}),
        ("correlate", {"keyword": "order-api"}),
        ("lookup_runbook", {"topic": "OOM JVM heap exhaustion"}),
        ("correlate", {"keyword": "java"}),
    ],
    "tls": [
        ("summarize_timeline", {}),
        ("extract_errors", {}),
        ("correlate", {"keyword": "nginx"}),
        ("lookup_runbook", {"topic": "TLS certificate expired 502"}),
        ("correlate", {"keyword": "upstream"}),
    ],
    "disk": [
        ("summarize_timeline", {}),
        ("extract_errors", {}),
        ("correlate", {"keyword": "postgres"}),
        ("lookup_runbook", {"topic": "disk full WAL No space left on device"}),
        ("correlate", {"keyword": "connection refused"}),
    ],
    "generic": [
        ("summarize_timeline", {}),
        ("extract_errors", {}),
        ("lookup_runbook", {"topic": "incident"}),
    ],
}


def _evidence_timestamp_key(line: str) -> tuple[bool, str]:
    """Sort evidence chronologically, keeping untimestamped lines last."""

    if len(line) >= 19 and line[4] == "-" and line[10] == "T":
        return (False, line[:19])
    return (True, line)


class MockProvider:
    """A deterministic fake model for demos and offline tests.

    The provider follows a per-sample tool-call script, then returns a final
    report assembled from the actual tool results. It never calls the network.
    """

    def __init__(
        self,
        sample: str | None = None,
        script: list[tuple[str, dict[str, Any]]] | None = None,
    ) -> None:
        self._forced_sample = sample
        self._script_override = script
        self._sample: str | None = None
        self._index = 0
        self.calls: list[dict[str, str]] = []

    def complete(
        self,
        messages: Sequence[Message],
        tools: Sequence[dict[str, Any]] | None = None,
    ) -> Completion:
        if self._sample is None:
            self._sample = self._forced_sample or detect_sample(_user_text(messages))

        script = self._script_override or _MOCK_SCRIPTS.get(self._sample, _MOCK_SCRIPTS["generic"])
        if self._index < len(script):
            name, arguments = script[self._index]
            self._index += 1
            self.calls.append({"name": name, "arguments": arguments})
            return Completion(
                tool_calls=[
                    ToolCall(
                        id=f"mock_call_{self._index}",
                        name=name,
                        arguments=arguments,
                    )
                ]
            )

        return Completion(text=json.dumps(self._final_report(messages)))

    def _tool_outputs(self, messages: Sequence[Message]) -> dict[str, dict[str, Any]]:
        outputs: dict[str, dict[str, Any]] = {}
        for message in messages:
            if message.role != "tool" or not message.name:
                continue
            try:
                data = json.loads(message.content)
            except json.JSONDecodeError:
                continue
            if isinstance(data, dict):
                outputs[message.name] = data
        return outputs

    def _evidence(self, messages: Sequence[Message]) -> list[str]:
        outputs = self._tool_outputs(messages)
        candidates: list[str] = []
        for line in outputs.get("extract_errors", {}).get("lines", []):
            if isinstance(line, str) and line:
                candidates.append(line)
        for item in outputs.get("correlate", {}).get("lines", []):
            if isinstance(item, dict) and item.get("raw"):
                candidates.append(str(item["raw"]))
        for message in messages:
            if message.role != "tool" or message.name != "correlate":
                continue
            try:
                data = json.loads(message.content)
            except json.JSONDecodeError:
                continue
            for item in data.get("lines", []):
                if isinstance(item, dict) and item.get("raw"):
                    candidates.append(str(item["raw"]))

        unique: list[str] = []
        seen: set[str] = set()
        for line in candidates:
            if line not in seen:
                seen.add(line)
                unique.append(line)

        sample = self._sample or "generic"
        if sample == "oom":
            ordered = self._pick(unique, "out of memory", "oom-killer", "killed process", "outofmemoryerror")
            ordered += self._pick(unique, "connection refused", "health check failed", "unavailable")
            ordered += self._pick(unique, "heap memory usage", "GC pause")[:3]
        elif sample == "tls":
            ordered = self._pick(unique, "certificate has expired", "ssl_do_handshake", "upstream", "502")
        elif sample == "disk":
            ordered = self._pick(
                unique,
                "no space left on device",
                "could not write",
                "pg_wal",
                "fatal",
                "connection refused",
            )
        else:
            ordered = list(unique)

        ordered = list(dict.fromkeys(ordered))
        ordered.sort(key=_evidence_timestamp_key)
        if not ordered:
            log_text = _user_text(messages)
            parsed = parse_log(log_text)
            ordered = [line.raw for line in parsed[:10]]
        return ordered[:10]

    @staticmethod
    def _pick(lines: list[str], *needles: str) -> list[str]:
        picked: list[str] = []
        for line in lines:
            lowered = line.lower()
            if any(needle in lowered for needle in needles) and line not in picked:
                picked.append(line)
        return picked

    def _final_report(self, messages: Sequence[Message]) -> dict[str, Any]:
        outputs = self._tool_outputs(messages)
        tools_used = list(dict.fromkeys(call["name"] for call in self.calls))
        evidence = self._evidence(messages)
        log_text = _user_text(messages)
        runbook = outputs.get("lookup_runbook", {})
        runbook_name = runbook.get("runbook")
        section_names = runbook.get("section_names") or []

        if runbook_name and section_names:
            runbook_ref = f"Runbook: {runbook_name} — {section_names[0]} section"
        elif runbook_name:
            runbook_ref = f"Runbook: {runbook_name}"
        else:
            runbook_ref = None

        sample = self._sample or "generic"
        if sample == "oom":
            process_match = re.search(r"Kill process (\d+) \(([^)]+)\)", log_text)
            if process_match:
                process = f"{process_match.group(2)} (PID {process_match.group(1)})"
            else:
                process = "the JVM process"
            report: dict[str, Any] = {
                "severity": "P1",
                "summary": (
                    "order-api on api-prod-01 climbed steadily to its memory limit, threw Java "
                    "heap OOM errors, and was killed by the Linux OOM killer; health checks "
                    "and requests began failing after the process was terminated."
                ),
                "likely_cause": (
                    "Sustained memory growth exhausted the JVM heap "
                    "(OutOfMemoryError: Java heap space), after which the Linux OOM killer "
                    f"terminated {process}. The service then became unavailable."
                ),
                "suggested_steps": [
                    "Confirm the OOM kill in the kernel log and the JVM heap/GC logs, "
                    "including the process ID and container memory limit.",
                    (
                        f"Capture a heap dump and thread/GC summary before restarting. ({runbook_ref})"
                        if runbook_ref
                        else "Capture a heap dump and thread/GC summary before restarting."
                    ),
                    "Raise the container or JVM heap limit, or fix the memory leak; "
                    "roll back the recent deployment if the growth began with a release.",
                    "Restart or replace order-api only after draining traffic, "
                    "then watch heap usage for the next 30 minutes.",
                    "Escalate to platform on-call and add alerts for OOM kills and sustained heap usage above 85%.",
                ],
                "confidence": 0.94,
            }
        elif sample == "tls":
            report = {
                "severity": "P2",
                "summary": (
                    "nginx on edge-01 began returning 502 responses after the upstream TLS "
                    "certificate for api-prod-02:8443 expired; handshake failures cascaded "
                    "into proxy errors for client requests."
                ),
                "likely_cause": (
                    "The upstream TLS certificate expired, so nginx could not complete TLS "
                    "handshakes with api-prod-02:8443 and returned 502 Bad Gateway to clients."
                ),
                "suggested_steps": [
                    "Confirm the certificate expiry and the exact upstream hostname/port from the nginx error log.",
                    (
                        f"Renew or replace the certificate and reload nginx without dropping traffic. ({runbook_ref})"
                        if runbook_ref
                        else "Renew or replace the certificate and reload nginx without dropping traffic."
                    ),
                    "Validate the new chain with an outside TLS probe and confirm a burst "
                    "of successful upstream handshakes.",
                    "Check for stale connection pools or load-balancer targets still pointing at the old certificate.",
                    "Add an expiry-soon monitor (for example 21 and 7 days) and a synthetic 502 alert.",
                ],
                "confidence": 0.93,
            }
        elif sample == "disk":
            report = {
                "severity": "P2",
                "summary": (
                    "PostgreSQL on db-prod-01 could not write WAL after the data volume filled, "
                    "and application connections were refused as the database became unavailable."
                ),
                "likely_cause": (
                    "The disk holding /var/lib/postgresql filled up, causing WAL write failures "
                    "(No space left on device) and ultimately connection refusals."
                ),
                "suggested_steps": [
                    "Confirm free space and inode usage on the data and WAL filesystems, "
                    "and identify the largest writers.",
                    (
                        f"Free space or expand the volume, then verify WAL archival "
                        f"and checkpoint progress. ({runbook_ref})"
                        if runbook_ref
                        else "Free space or expand the volume, then verify WAL archival and checkpoint progress."
                    ),
                    "Restart PostgreSQL only after the filesystem has space, "
                    "and validate recovery and connection acceptance.",
                    "Review autovacuum, backup, and log-growth settings that consumed the remaining capacity.",
                    "Add capacity and inode alerts with a lower threshold and a runbook link for disk-full events.",
                ],
                "confidence": 0.92,
            }
        else:
            report = {
                "severity": "P3",
                "summary": (
                    "The log contains error-severity activity that warrants review, but the "
                    "mock provider has no incident-specific pattern for this input."
                ),
                "likely_cause": (
                    "No single cause could be determined from the available evidence; review "
                    "the highest-severity lines and correlated components."
                ),
                "suggested_steps": [
                    "Review the evidence lines and their timestamps for the earliest failure.",
                    "Correlate the affected service with recent deploys, "
                    "configuration changes, and infrastructure events.",
                    "Escalate to the on-call engineer if customers are impacted or the cause remains unclear.",
                ],
                "confidence": 0.35,
            }

        report["evidence"] = evidence
        report["tools_used"] = tools_used
        return report


def _system_text(messages: Sequence[Message]) -> str:
    return "\n\n".join(message.content for message in messages if message.role == "system" and message.content)


def _to_anthropic_messages(messages: Sequence[Message]) -> tuple[str, list[dict[str, Any]]]:
    """Convert sift messages to the Anthropic messages API shape."""

    system_parts: list[str] = []
    converted: list[dict[str, Any]] = []
    pending_tool_results: list[dict[str, Any]] = []

    def flush_tool_results() -> None:
        if pending_tool_results:
            converted.append({"role": "user", "content": pending_tool_results})
            pending_tool_results.clear()

    for message in messages:
        if message.role == "system":
            system_parts.append(message.content)
        elif message.role == "user":
            flush_tool_results()
            converted.append({"role": "user", "content": message.content})
        elif message.role == "assistant":
            flush_tool_results()
            content: list[dict[str, Any]] = []
            if message.content:
                content.append({"type": "text", "text": message.content})
            for call in message.tool_calls:
                content.append(
                    {
                        "type": "tool_use",
                        "id": call.id,
                        "name": call.name,
                        "input": call.arguments,
                    }
                )
            converted.append(
                {"role": "assistant", "content": content or [{"type": "text", "text": ""}]}
            )
        elif message.role == "tool":
            pending_tool_results.append(
                {
                    "type": "tool_result",
                    "tool_use_id": message.tool_call_id or "",
                    "content": message.content,
                }
            )

    flush_tool_results()
    return "\n\n".join(part for part in system_parts if part), converted


def _block_text(block: Any) -> str:
    if isinstance(block, dict):
        return str(block.get("text") or "")
    return str(getattr(block, "text", "") or "")


def _parse_anthropic_content(content: Any) -> Completion:
    text_parts: list[str] = []
    calls: list[ToolCall] = []

    for block in content or []:
        block_type = block.get("type") if isinstance(block, dict) else getattr(block, "type", None)
        if block_type == "text":
            text = _block_text(block)
            if text:
                text_parts.append(text)
        elif block_type == "tool_use":
            if isinstance(block, dict):
                call_id = str(block.get("id") or "")
                name = str(block.get("name") or "")
                raw_input = block.get("input") or {}
            else:
                call_id = str(getattr(block, "id", "") or "")
                name = str(getattr(block, "name", "") or "")
                raw_input = getattr(block, "input", None) or {}
            if not name:
                continue
            arguments = raw_input if isinstance(raw_input, dict) else {"input": raw_input}
            calls.append(ToolCall(id=call_id, name=name, arguments=arguments))

    return Completion(
        text="\n".join(text_parts),
        tool_calls=calls,
        stop_reason="tool_use" if calls else "stop",
    )


class AnthropicProvider:
    """Chat-completion-style provider for the Anthropic Messages API."""

    def __init__(
        self,
        model: str | None = None,
        api_key: str | None = None,
        base_url: str | None = None,
    ) -> None:
        self.model = model or os.environ.get("SIFT_MODEL", "claude-sonnet-4-5")
        self.api_key = api_key or os.environ.get("ANTHROPIC_API_KEY")
        self.base_url = base_url or os.environ.get("ANTHROPIC_BASE_URL")
        self._client: Any = None

    def complete(
        self,
        messages: Sequence[Message],
        tools: Sequence[dict[str, Any]] | None = None,
    ) -> Completion:
        if not self.api_key:
            raise ProviderError(
                "ANTHROPIC_API_KEY is not set. Export it or use --provider mock for offline triage."
            )

        try:
            import anthropic  # type: ignore[import-not-found]
        except ImportError:
            return self._complete_http(messages, tools)

        if self._client is None:
            kwargs: dict[str, Any] = {"api_key": self.api_key}
            if self.base_url:
                kwargs["base_url"] = self.base_url
            self._client = anthropic.Anthropic(**kwargs)

        system, converted = _to_anthropic_messages(messages)
        request: dict[str, Any] = {
            "model": self.model,
            "max_tokens": 4096,
            "messages": converted,
            "tools": list(tools or TOOL_SCHEMAS),
        }
        if system:
            request["system"] = system

        response = self._client.messages.create(**request)
        return _parse_anthropic_content(response.content)

    def _complete_http(
        self,
        messages: Sequence[Message],
        tools: Sequence[dict[str, Any]] | None = None,
    ) -> Completion:
        try:
            import httpx  # type: ignore[import-not-found]
        except ImportError as exc:
            raise ProviderError(
                "The Anthropic provider needs either the 'anthropic' package or httpx. "
                "Install with 'pip install sift[anthropic]' or 'pip install sift[httpx]'."
            ) from exc

        system, converted = _to_anthropic_messages(messages)
        payload: dict[str, Any] = {
            "model": self.model,
            "max_tokens": 4096,
            "messages": converted,
            "tools": list(tools or TOOL_SCHEMAS),
        }
        if system:
            payload["system"] = system

        base = (self.base_url or "https://api.anthropic.com").rstrip("/")
        url = f"{base}/messages" if base.endswith("/v1") else f"{base}/v1/messages"
        response = httpx.post(
            url,
            headers={
                "x-api-key": self.api_key,
                "anthropic-version": "2023-06-01",
                "content-type": "application/json",
            },
            json=payload,
            timeout=120.0,
        )
        if response.status_code >= 400:
            raise ProviderError(
                f"Anthropic API error {response.status_code}: {response.text[:500]}"
            )
        return _parse_anthropic_content(response.json().get("content", []))