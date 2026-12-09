from __future__ import annotations

import json

import pytest

from sift.models import Report
from sift.report import render_json, render_markdown


def sample_report() -> Report:
    return Report(
        severity="P2",
        summary="A test service returned errors.",
        likely_cause="A downstream dependency timed out.",
        evidence=["2026-12-08T10:00:00Z host app[1]: ERROR downstream timeout"],
        suggested_steps=["Check the dependency health", "Roll back if needed"],
        confidence=0.8,
        tools_used=["extract_errors", "extract_errors", "correlate"],
    )


def test_to_dict_has_exactly_the_required_keys():
    data = sample_report().to_dict()
    assert set(data) == {
        "severity",
        "summary",
        "likely_cause",
        "evidence",
        "suggested_steps",
        "confidence",
        "tools_used",
    }
    assert data["tools_used"] == ["extract_errors", "correlate"]


def test_json_roundtrip():
    report = sample_report()
    restored = Report.from_dict(json.loads(render_json(report)))
    assert restored == report


def test_markdown_contains_report_sections_and_safety_notice():
    markdown = render_markdown(sample_report())
    assert "# Incident report — P2" in markdown
    assert "## Summary" in markdown
    assert "## Likely cause" in markdown
    assert "## Evidence" in markdown
    assert "## Suggested steps" in markdown
    assert "read-only" in markdown.lower()
    assert "did not execute commands" in markdown.lower()


def test_report_validation_rejects_bad_severity_and_empty_evidence():
    with pytest.raises(ValueError):
        Report(
            severity="P5",
            summary="x",
            likely_cause="y",
            evidence=["line"],
            suggested_steps=["step"],
            confidence=0.5,
            tools_used=[],
        )
    with pytest.raises(ValueError):
        Report(
            severity="P1",
            summary="x",
            likely_cause="y",
            evidence=[],
            suggested_steps=["step"],
            confidence=0.5,
            tools_used=[],
        )