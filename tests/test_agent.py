from __future__ import annotations

import json
from pathlib import Path

from sift.agent import run_agent
from sift.models import Completion, ToolCall
from sift.providers import MockProvider

ROOT = Path(__file__).resolve().parents[1]
RUNBOOKS = ROOT / "samples" / "runbooks"


class CapturingProvider(MockProvider):
    def __init__(self) -> None:
        super().__init__()
        self.user_texts: list[str] = []

    def complete(self, messages, tools=None):  # type: ignore[override]
        for message in messages:
            if message.role == "user":
                self.user_texts.append(message.content)
        return super().complete(messages, tools)


class LoopProvider:
    """Always asks for a tool call, to prove the loop caps itself at eight."""

    def __init__(self) -> None:
        self.tool_calls = 0
        self.final_calls = 0

    def complete(self, messages, tools=None):
        if not tools:
            self.final_calls += 1
            return Completion(
                text=json.dumps(
                    {
                        "severity": "P3",
                        "summary": "Final answer after the cap.",
                        "likely_cause": "The loop reached its tool-call cap.",
                        "evidence": ["2026-12-08T10:00:00Z host app[1]: ERROR boom"],
                        "suggested_steps": ["Investigate the evidence."],
                        "confidence": 0.2,
                        "tools_used": [],
                    }
                )
            )
        self.tool_calls += 1
        return Completion(
            tool_calls=[
                ToolCall(
                    id=f"call-{self.tool_calls}",
                    name="extract_errors",
                    arguments={},
                )
            ]
        )


class BadProvider:
    def complete(self, messages, tools=None):
        return Completion(text="I cannot produce a structured report.")


def test_oom_sample_is_classified_as_memory(oom_log, runbook_dir):
    provider = MockProvider()
    report = run_agent(oom_log, provider, str(runbook_dir))

    assert report.severity in {"P1", "P2"}
    cause = report.likely_cause.lower()
    assert "memory" in cause or "oom" in cause
    evidence = "\n".join(report.evidence)
    assert "OutOfMemoryError" in evidence
    assert "Killed process 48213" in evidence
    assert "heap memory usage" in evidence
    assert {"extract_errors", "correlate", "lookup_runbook"} <= set(report.tools_used)
    assert 0 < report.confidence <= 1
    assert report.summary
    assert report.suggested_steps
    assert any("Runbook:" in step for step in report.suggested_steps)
    assert len(provider.calls) <= 8


def test_all_three_samples_produce_structured_reports():
    samples = [
        ("oom-jvm.log", "P1", ("memory", "oom")),
        ("tls-502.log", "P2", ("certificate", "502")),
        ("disk-full-wal.log", "P2", ("space", "wal")),
    ]
    for filename, expected_severity, needles in samples:
        log = (ROOT / "samples" / filename).read_text(encoding="utf-8")
        report = run_agent(log, MockProvider(), str(RUNBOOKS))
        assert report.severity == expected_severity, filename
        cause = report.likely_cause.lower()
        assert any(needle in cause for needle in needles), filename
        assert report.evidence
        assert report.suggested_steps
        assert report.tools_used


def test_redaction_happens_before_the_llm_sees_the_log(oom_log, runbook_dir):
    secret = "hunter2"
    poisoned = oom_log.replace(
        "starting order-api 2.14.0",
        f"starting order-api 2.14.0 password={secret}",
        1,
    )
    provider = CapturingProvider()
    run_agent(poisoned, provider, str(runbook_dir))

    assert provider.user_texts
    assert all(secret not in text for text in provider.user_texts)
    assert any("[REDACTED]" in text for text in provider.user_texts)


def test_agent_loop_stops_at_eight_tool_calls(oom_log, runbook_dir):
    provider = LoopProvider()
    report = run_agent(oom_log, provider, str(runbook_dir), max_tool_calls=8)
    assert provider.tool_calls == 8
    assert provider.final_calls == 1
    assert report.severity == "P3"
    assert report.evidence


def test_invalid_model_output_falls_back_to_a_safe_report(oom_log, runbook_dir):
    report = run_agent(oom_log, BadProvider(), str(runbook_dir))
    assert report.severity == "P3"
    assert report.confidence == 0.1
    assert report.evidence
    assert report.suggested_steps