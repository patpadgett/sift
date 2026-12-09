"""The read-only agent loop.

The loop is intentionally small: the model emits tool calls, the loop executes
them against the parsed log and local runbooks, appends the results, and repeats
until the model returns a final report or the eight-call cap is reached. The cap
is enforced by the loop, not left to the model.
"""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from typing import Any

from .models import Message, Report
from .parsing import parse_log
from .providers import Provider
from .redact import redact
from .tools import TOOL_SCHEMAS, ToolRunner

SYSTEM_PROMPT = """You are sift, a read-only incident-triage agent for Linux logs.

You receive a log extract and a set of local, read-only tools. Use the tools to
find the earliest errors, correlate one service or host through time, consult the
matching runbook, and understand how event density changes over the incident.
You must never execute commands or change system state; you advise a human who acts.

Severity rubric:
- P1: active outage, data-loss or corruption risk, security exposure, or broad
  customer impact requiring immediate human action.
- P2: major degradation, partial outage, or a single critical path failing with
  a viable workaround.
- P3: limited impact, internal-only degradation, or a warning that needs follow-up.
- P4: cosmetic, informational, or no customer impact.

Return a final JSON object with exactly these keys:
- severity: one of P1, P2, P3, P4
- summary: a concise factual summary
- likely_cause: the most likely cause, or an explicit statement that the evidence is insufficient
- evidence: an array of verbatim log lines, including timestamps
- suggested_steps: an ordered array of human runbook-style steps; reference runbook
  sections when lookup_runbook was used
- confidence: a number from 0 to 1
- tools_used: the tools you called

Do not invent log lines. If the evidence is ambiguous, say so and lower confidence.
The log has already been redacted for secrets; never ask for raw secrets."""


def _parse_report_text(text: str, tools_used: Sequence[str]) -> Report | None:
    """Parse and validate a final report from model text."""

    candidates = [text]
    fenced = re.search(r"```(?:json)?\s*(.*?)```", text, re.DOTALL | re.IGNORECASE)
    if fenced is not None:
        candidates.insert(0, fenced.group(1))

    for candidate in candidates:
        data: Any = None
        try:
            data = json.loads(candidate)
        except json.JSONDecodeError:
            start = candidate.find("{")
            end = candidate.rfind("}")
            if start == -1 or end <= start:
                continue
            try:
                data = json.loads(candidate[start : end + 1])
            except json.JSONDecodeError:
                continue

        if not isinstance(data, dict):
            continue

        merged = dict(data)
        if not merged.get("tools_used"):
            merged["tools_used"] = list(tools_used)
        try:
            return Report.from_dict(merged)
        except ValueError:
            continue
    return None


def _fallback_report(
    runner: ToolRunner,
    tools_used: Sequence[str],
    reason: str,
) -> Report:
    """Build a safe, useful report when the model cannot produce valid JSON."""

    errors = runner.extract_errors()
    evidence = [str(line) for line in errors.get("lines", []) if str(line).strip()]
    if not evidence:
        evidence = [line.raw for line in runner.lines[:10] if line.raw.strip()]
    if not evidence:
        evidence = ["(no log lines available)"]

    return Report(
        severity="P3",
        summary=(
            "Automated triage could not produce a structured report "
            f"({reason}). Review the evidence and escalate to a human on-call engineer."
        ),
        likely_cause="No definitive cause could be determined from the available tool results.",
        evidence=evidence[:10],
        suggested_steps=[
            "Review the evidence lines and their timestamps for the earliest failure.",
            "Correlate the affected service with recent changes and infrastructure events.",
            "Escalate to the on-call engineer if the issue is impacting customers.",
        ],
        confidence=0.1,
        tools_used=list(tools_used),
    )


def run_agent(
    log_text: str,
    provider: Provider,
    runbook_dir: str | None = None,
    *,
    max_tool_calls: int = 8,
) -> Report:
    """Run the read-only agent loop and return a structured report."""

    safe_text = redact(log_text)
    lines = parse_log(safe_text)
    runner = ToolRunner(lines, runbook_dir)
    messages: list[Message] = [
        Message(role="system", content=SYSTEM_PROMPT),
        Message(role="user", content=safe_text),
    ]
    tools_used: list[str] = []
    call_count = 0

    while True:
        available_tools = TOOL_SCHEMAS if call_count < max_tool_calls else []
        completion = provider.complete(messages, available_tools)

        if not completion.tool_calls:
            report = _parse_report_text(completion.text, tools_used)
            if report is not None:
                return report
            return _fallback_report(
                runner, tools_used, "the provider did not return a valid report"
            )

        executable = list(completion.tool_calls)
        if call_count + len(executable) > max_tool_calls:
            executable = executable[: max(0, max_tool_calls - call_count)]

        if not executable:
            # The provider tried to exceed the cap; ask for a final answer.
            final = provider.complete(messages, [])
            report = _parse_report_text(final.text, tools_used)
            return report or _fallback_report(
                runner, tools_used, "the tool-call limit was reached"
            )

        messages.append(
            Message(
                role="assistant",
                content=completion.text,
                tool_calls=executable,
            )
        )
        for call in executable:
            result = runner.execute(call.name, call.arguments)
            tools_used.append(call.name)
            call_count += 1
            messages.append(
                Message(
                    role="tool",
                    content=json.dumps(result),
                    tool_call_id=call.id,
                    name=call.name,
                )
            )

        if call_count >= max_tool_calls:
            final = provider.complete(messages, [])
            report = _parse_report_text(final.text, tools_used)
            return report or _fallback_report(
                runner, tools_used, "the tool-call limit was reached"
            )