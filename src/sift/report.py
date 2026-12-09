"""Render structured reports as Markdown or JSON."""

from __future__ import annotations

import json
from typing import Literal

from .models import Report

OutputFormat = Literal["md", "json"]


def render_markdown(report: Report) -> str:
    fence = "```"
    if any("```" in line for line in report.evidence):
        fence = "~~~"

    lines = [
        f"# Incident report — {report.severity}",
        "",
        f"**Severity:** {report.severity}  ",
        f"**Confidence:** {report.confidence:.0%}  ",
        "**Tools used:** "
        + (", ".join(f"`{tool}`" for tool in report.tools_used) if report.tools_used else "none"),
        "",
        "## Summary",
        "",
        report.summary,
        "",
        "## Likely cause",
        "",
        report.likely_cause,
        "",
        "## Evidence",
        "",
        f"{fence}text",
    ]
    lines.extend(report.evidence)
    lines.extend(
        [
            fence,
            "",
            "## Suggested steps",
            "",
        ]
    )
    for number, step in enumerate(report.suggested_steps, start=1):
        lines.append(f"{number}. {step}")

    lines.extend(
        [
            "",
            "---",
            "_sift is a read-only triage assistant. It did not execute commands or change "
            "system state. A human should verify the evidence and act._",
            "",
        ]
    )
    return "\n".join(lines)


def render_json(report: Report) -> str:
    return json.dumps(report.to_dict(), indent=2) + "\n"


def render(report: Report, output_format: OutputFormat) -> str:
    if output_format == "json":
        return render_json(report)
    return render_markdown(report)