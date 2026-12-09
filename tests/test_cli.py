from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def run_cli(*args: str, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    existing = env.get("PYTHONPATH")
    env["PYTHONPATH"] = str(ROOT / "src") + (
        os.pathsep + existing if existing else ""
    )
    return subprocess.run(
        [sys.executable, "-m", "sift", *args],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        input=input_text,
        timeout=30,
    )


@pytest.mark.parametrize(
    ("filename", "expected_severity", "cause_needles"),
    [
        ("oom-jvm.log", "P1", ("memory", "oom")),
        ("tls-502.log", "P2", ("certificate", "502")),
        ("disk-full-wal.log", "P2", ("space", "wal")),
    ],
)
def test_analyze_all_samples_in_mock_mode(filename, expected_severity, cause_needles):
    result = run_cli(
        "analyze",
        f"samples/{filename}",
        "--provider",
        "mock",
        "--format",
        "json",
    )
    assert result.returncode == 0, result.stderr
    data = json.loads(result.stdout)

    assert data["severity"] == expected_severity
    assert set(data) == {
        "severity",
        "summary",
        "likely_cause",
        "evidence",
        "suggested_steps",
        "confidence",
        "tools_used",
    }
    cause = data["likely_cause"].lower()
    assert any(needle in cause for needle in cause_needles)
    assert data["evidence"]
    assert data["suggested_steps"]
    assert data["tools_used"]
    assert 0 <= data["confidence"] <= 1


def test_demo_runs_offline_and_reports_oom():
    result = run_cli("demo", "--format", "json")
    assert result.returncode == 0, result.stderr
    data = json.loads(result.stdout)

    assert data["severity"] in {"P1", "P2"}
    evidence = "\n".join(data["evidence"])
    assert "OutOfMemoryError" in evidence or "Killed process" in evidence
    assert "memory" in data["likely_cause"].lower() or "oom" in data["likely_cause"].lower()
    assert "lookup_runbook" in data["tools_used"]
    assert any("Runbook:" in step for step in data["suggested_steps"])


def test_demo_markdown_output():
    result = run_cli("demo", "--format", "md")
    assert result.returncode == 0, result.stderr
    assert "# Incident report — P1" in result.stdout
    assert "## Evidence" in result.stdout
    assert "## Suggested steps" in result.stdout
    assert "read-only" in result.stdout.lower()


def test_markdown_output_for_analyze():
    result = run_cli(
        "analyze",
        "samples/oom-jvm.log",
        "--provider",
        "mock",
        "--format",
        "md",
    )
    assert result.returncode == 0, result.stderr
    assert "Incident report" in result.stdout
    assert "Likely cause" in result.stdout
    assert "Evidence" in result.stdout
    assert "Suggested steps" in result.stdout


def test_version():
    result = run_cli("--version")
    assert result.returncode == 0
    assert "0.1.0" in result.stdout


def test_stdin_input():
    log = (ROOT / "samples" / "oom-jvm.log").read_text(encoding="utf-8")
    result = run_cli(
        "analyze",
        "-",
        "--provider",
        "mock",
        "--format",
        "json",
        input_text=log,
    )
    assert result.returncode == 0, result.stderr
    data = json.loads(result.stdout)
    assert data["severity"] == "P1"
    assert any("OutOfMemoryError" in line or "Killed process" in line for line in data["evidence"])


def test_missing_log_file_returns_error():
    result = run_cli("analyze", "/does/not/exist.log", "--provider", "mock")
    assert result.returncode == 2
    assert "cannot read" in result.stderr


def test_missing_runbooks_directory_returns_error():
    result = run_cli(
        "analyze",
        "samples/oom-jvm.log",
        "--provider",
        "mock",
        "--runbooks",
        "/does/not/exist/runbooks",
    )
    assert result.returncode == 2
    assert "runbook directory not found" in result.stderr

def test_demo_sample_flag_runs_tls_and_disk():
    for sample, needle in (("tls", "certificate"), ("disk", "space")):
        result = run_cli("demo", "--sample", sample)
        assert result.returncode == 0
        assert needle in result.stdout.lower()
