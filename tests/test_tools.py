from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sift.parsing import parse_log
from sift.tools import ToolRunner, correlate, extract_errors, lookup_runbook, summarize_timeline

SMALL_LOG = """\
2026-12-08T10:00:00Z host app[1]: INFO starting
2026-12-08T10:00:05Z host app[1]: ERROR payment timeout
2026-12-08T10:00:10Z host app[1]: ERROR payment timeout
2026-12-08T10:01:00Z host db[2]: ERROR out of memory
2026-12-08T10:01:05Z host app[1]: WARN slow query
"""


def lines() -> list:
    return parse_log(SMALL_LOG)


def test_extract_errors_groups_counts_and_timestamps():
    result = extract_errors(lines())
    assert result["total_errors"] == 3
    assert result["distinct_count"] == 2

    payment = next(error for error in result["errors"] if "payment timeout" in error["message"])
    assert payment["count"] == 2
    assert payment["first_seen"].endswith("10:00:05Z")
    assert payment["last_seen"].endswith("10:00:10Z")
    assert len(payment["examples"]) == 2

    memory = next(error for error in result["errors"] if "out of memory" in error["message"])
    assert memory["count"] == 1
    assert memory["first_seen"] == memory["last_seen"]


def test_extract_errors_ignores_info_and_warning():
    result = extract_errors(lines())
    assert all("slow query" not in line for line in result["lines"])


def test_correlate_returns_time_order_and_exact_lines():
    result = correlate("payment", lines())
    assert result["count"] == 2
    assert [line["raw"] for line in result["lines"]] == [
        line for line in SMALL_LOG.splitlines() if "payment timeout" in line
    ]
    assert result["first_seen"].endswith("10:00:05Z")
    assert result["last_seen"].endswith("10:00:10Z")


def test_correlate_empty_keyword_and_no_matches():
    assert correlate("   ", lines())["count"] == 0
    assert correlate("does-not-exist", lines())["count"] == 0


def test_summarize_timeline_buckets_by_minute():
    result = summarize_timeline(lines())
    assert result["bucket"] == "minute"
    assert len(result["buckets"]) == 2
    first, second = result["buckets"]
    assert first["minute"].endswith("10:00:00Z")
    assert first["total"] == 3
    assert first["errors"] == 2
    assert second["minute"].endswith("10:01:00Z")
    assert second["total"] == 2
    assert second["errors"] == 1
    assert result["peak_error_minute"].endswith("10:00:00Z")


def test_summarize_timeline_without_timestamps():
    result = summarize_timeline(parse_log("app[1]: ERROR no timestamps here\n"))
    assert result["buckets"] == []
    assert "no timestamps" in result["note"]


def test_lookup_runbook_matches_oom_tls_and_disk(runbook_dir):
    oom = lookup_runbook("OOM JVM heap", runbook_dir)
    assert oom["found"] is True
    assert oom["runbook"] == "oom-jvm.md"
    assert oom["sections"]

    tls = lookup_runbook("TLS certificate expired 502", runbook_dir)
    assert tls["found"] is True
    assert tls["runbook"] == "tls-cert-502.md"

    disk = lookup_runbook("disk full WAL No space left on device", runbook_dir)
    assert disk["found"] is True
    assert disk["runbook"] == "disk-full-wal.md"


def test_lookup_runbook_no_match(runbook_dir):
    result = lookup_runbook("zzzzz nonexistent topic", runbook_dir)
    assert result["found"] is False
    assert result["runbook"] is None


def test_summarize_timeline_uses_five_minute_buckets_for_long_logs():
    start = datetime(2026, 1, 1, tzinfo=UTC)
    log = "\n".join(
        (
            (start + timedelta(minutes=offset)).isoformat().replace("+00:00", "Z")
            + " host app[1]: ERROR boom"
        )
        for offset in range(0, 25 * 60, 10)
    )
    result = summarize_timeline(parse_log(log))
    assert result["bucket"] == "5min"
    assert result["buckets"]
    assert result["buckets"][0]["errors"] == 1


def test_tool_runner_dispatches_and_handles_errors(runbook_dir):
    runner = ToolRunner(lines(), runbook_dir)
    assert runner.extract_errors()["total_errors"] == 3
    assert runner.correlate("payment")["count"] == 2
    assert runner.summarize_timeline()["buckets"]
    assert runner.lookup_runbook("OOM JVM")["found"] is True
    assert "unknown tool" in runner.execute("bogus", {})["error"]