from __future__ import annotations

from sift.parsing import parse_log


def test_parse_iso_full_line():
    lines = parse_log(
        "2026-12-08T10:00:00.123Z api-prod-01 order-api[48213]: ERROR payment timeout\n"
    )
    assert len(lines) == 1
    line = lines[0]
    assert line.ts is not None
    assert line.ts.year == 2026
    assert line.host == "api-prod-01"
    assert line.service == "order-api"
    assert line.pid == 48213
    assert line.level == "ERROR"
    assert line.message == "payment timeout"
    assert line.raw.endswith("payment timeout")


def test_parse_plain_line_without_timestamp():
    lines = parse_log("order-api[48213]: INFO still starting\n")
    assert len(lines) == 1
    line = lines[0]
    assert line.ts is None
    assert line.service == "order-api"
    assert line.pid == 48213
    assert line.level == "INFO"


def test_parse_syslog_timestamp():
    lines = parse_log("Dec  8 10:00:00 web01 sshd[1234]: Accepted password for alice\n")
    assert len(lines) == 1
    assert lines[0].ts is not None
    assert lines[0].host == "web01"
    assert lines[0].service == "sshd"
    assert lines[0].pid == 1234


def test_parse_detects_http_5xx_in_access_logs():
    lines = parse_log(
        '2026-12-08T10:00:00Z edge-01 nginx[812]: '
        '10.0.0.1 - - [08/Dec/2026:10:00:00 +0000] "GET /api HTTP/1.1" 502 121 "-" "curl/8.0"\n'
    )
    assert lines[0].level == "ERROR"


def test_parse_keeps_blank_lines_out_and_preserves_order():
    lines = parse_log("\n2026-12-08T10:00:00Z h a[1]: INFO one\n\n2026-12-08T10:00:01Z h a[1]: ERROR two\n")
    assert len(lines) == 2
    assert lines[0].message == "one"
    assert lines[1].message == "two"