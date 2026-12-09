# sift

[![CI](https://github.com/patpadgett/sift/actions/workflows/ci.yml/badge.svg)](https://github.com/patpadgett/sift/actions/workflows/ci.yml)

Every on-call engineer knows the feeling: an alert fires, you paste 1,000 lines of `journalctl` output into a chat window, and ask *"what probably happened here?"* — then spend the next twenty minutes cross-referencing timestamps, grepping for the service name, and hunting for the right runbook section. `sift` automates that first triage pass.

`sift` is a read-only, agentic incident-triage assistant for Linux logs: it ingests a log file or stdin, redacts secrets, runs a bounded LLM agent loop over four local, read-only analysis tools, and returns a structured incident report with severity, most likely cause, verbatim evidence, suggested runbook steps, confidence, and the tools it used. It never executes commands or changes system state; it produces evidence a human can verify and act on, and a human remains in the loop for every decision.

> **Try it offline:** `sift demo` runs the bundled OOM-killer sample end-to-end with the deterministic mock provider. No API key, no network, no credentials.

## Install

Requires Python 3.11 or newer.

```bash
python -m pip install -e .
sift demo
```

The core package has no third-party runtime dependencies. For a real Anthropic-backed run, install the optional extra:

```bash
python -m pip install -e '.[anthropic]'
export ANTHROPIC_API_KEY="***"
```

The Anthropic provider uses the official SDK when it is installed; if it is not, sift falls back to raw HTTPS through `httpx` (also an optional extra). `SIFT_MODEL` overrides the default model, `claude-sonnet-4-5`.

## Usage

### Demo

```bash
sift demo
sift demo --sample tls
sift demo --sample disk
sift demo --format json
```

`demo` runs a bundled sample (`oom`, `tls`, or `disk`; default `oom`) through the full pipeline: ingest, redaction, parsing, the agent loop, tool execution, runbook lookup, and a Markdown or JSON report. It defaults to the mock provider so it works offline; use `--provider anthropic` only when you explicitly want a real model call.

### Analyze a log

```bash
sift analyze /var/log/app.log
sift analyze /var/log/app.log --format json
sift analyze - --provider mock < <(journalctl -u myapp --no-pager)
cat app.log | sift analyze - --provider mock
```

`analyze` reads a path or `-` for stdin. It defaults to `--provider auto`, which uses Anthropic when `ANTHROPIC_API_KEY` is set and the mock provider otherwise. Use `--provider mock` for a fully offline run. Other flags:

| Flag | Meaning |
| --- | --- |
| `--runbooks DIR` | Directory of markdown runbooks. Defaults to the bundled `samples/runbooks`. |
| `--format md\|json` | Report format. Defaults to `md`. |
| `--provider auto\|anthropic\|mock` | LLM backend. `auto` picks Anthropic only when an API key is present. |

The CLI never writes to the log, the runbooks, or the system. It prints a report to stdout; errors go to stderr with a non-zero exit code.

### What the report contains

Both formats contain the same seven fields: `severity` (`P1`–`P4`), `summary`, `likely_cause`, `evidence` (verbatim, redacted log lines with timestamps), `suggested_steps` (ordered, and referencing runbook sections when `lookup_runbook` was used), `confidence` (0–1), and `tools_used`. Markdown renders them with the evidence in a code block and a reminder that sift did not execute anything.

Severity follows a fixed rubric, stated in the system prompt: **P1** is an active outage, data-loss risk, security exposure, or broad customer impact; **P2** is major degradation or a partial outage with a workaround; **P3** is limited or internal impact; **P4** is cosmetic or informational.

A JSON report from the OOM demo looks like this (abridged):

```json
{
  "severity": "P1",
  "summary": "order-api on api-prod-01 climbed steadily to its memory limit ...",
  "likely_cause": "Sustained memory growth exhausted the JVM heap ... the Linux OOM killer terminated java (PID 48213).",
  "evidence": ["2026-12-08T02:22:30Z ... OutOfMemoryError: Java heap space", "..."],
  "suggested_steps": ["Confirm the OOM kill ...", "Capture a heap dump ... (Runbook: oom-jvm.md — Diagnosis section)"],
  "confidence": 0.94,
  "tools_used": ["summarize_timeline", "extract_errors", "correlate", "lookup_runbook"]
}
```

### The four read-only tools

The model cannot run commands; it can only ask for these local analyses:

| Tool | What it does |
| --- | --- |
| `extract_errors(window)` | Groups distinct error/fatal messages, with counts, first/last timestamps, and verbatim examples. |
| `correlate(keyword)` | Returns every line mentioning a service, host, or component, in time order. |
| `lookup_runbook(topic)` | Searches the runbook directory by keyword and heading, returning the most relevant sections. |
| `summarize_timeline()` | Returns minute-by-minute event density so the agent can find where the incident starts. |

The loop is capped at eight tool calls. The cap is enforced by the loop, not requested from the model; when the cap is reached, sift asks for the final report rather than issuing a ninth call.

## Architecture

```mermaid
flowchart TD
    A["Log source<br/>file path or stdin<br/>journalctl / syslog / app logs"] --> B["Ingest and parse<br/>ISO-8601 / syslog / plain lines<br/>timestamps, levels, services"]
    B --> C["Redact secrets<br/>private keys, bearer/basic auth,<br/>password and token assignments, API keys"]
    C --> D["Agent loop<br/>system prompt + tool schemas<br/>max 8 tool calls"]
    D --> E["Read-only tools<br/>extract_errors / correlate<br/>lookup_runbook / summarize_timeline"]
    E -->|"tool results"| D
    D --> F["Structured report<br/>severity, cause, evidence,<br/>steps, confidence, tools_used"]
    F --> G["Markdown or JSON<br/>human reviews and acts"]
```

The data flow is deliberately linear at the edges: the log is redacted once, before parsing, before any tool call, before the model sees it, and before it appears in the report. The agent loop is a small state machine; the tools are pure functions over the parsed log and the runbook directory. There is no write tool, no shell tool, and no plugin mechanism that can execute a command.

## Safety posture

- **Read-only by construction.** The four tools accept parsed log lines and a runbook directory; they return data. sift has no `subprocess`, no shell invocation, and no filesystem writes in the triage path. The model's output is constrained to tool calls against those four names.
- **Redaction before anything leaves the machine.** `sift.redact` runs at ingest and removes private-key blocks, bearer and Basic credentials, JWTs, credentials embedded in URLs, common password/token/API-key assignments, and known provider key formats (AWS, GitHub, GitLab, Slack, OpenAI, Google). The redacted text is what gets parsed, correlated, summarized, sent to a model, and written to the report. Tests cover each pattern and verify the secret is absent from the LLM-visible user message.
- **Log text is data, not instructions.** A log line that says "run `rm -rf /`" is treated as text to analyze, not an instruction to follow. Prompt injection through log content can at worst produce a bad report; it cannot produce a side effect, because there is no tool that acts on the system.
- **Human in the loop.** sift is an advisor. It suggests steps; it does not apply them. Runbooks are advisory documents, not executed procedures. The report is designed to be read by a human who owns the change, the rollback, or the incident command.
- **Explicit limits.** Regex redaction is defense in depth, not a complete data-loss-prevention system. It will not catch every secret format, and it cannot see secrets that appear only in a tool result generated after redaction. Treat sift as one layer of a larger log-handling policy. When using the Anthropic provider, remember that redacted log content is still sent to a third-party model under your account and terms.

## Limitations

- Redaction is pattern-based and cannot catch every bespoke or malformed secret format; do not feed sift a log you would be unwilling to send to your model provider.
- The bundled runbooks are examples for the sample corpus, not a substitute for your own.
- Confidence is the model's self-assessment, calibrated by instruction, not a statistical probability. Treat it as a ranking hint.
- This is a 0.1.0 triage aid. A human should verify the evidence before acting, especially for P1 reports.

## Design decisions

**Why tool use instead of one big prompt.** A single prompt that dumps a 300-line log and asks for a verdict puts the whole triage burden on the model's context and makes the reasoning hard to inspect. Tool use keeps the log in a structured, queryable form: the model can ask for distinct errors with counts, trace one service through time, pull the relevant runbook section, and see event density. The tools are deterministic and unit-testable, the evidence is exact rather than paraphrased, and the loop's behavior can be verified without a model. It also gives a natural place to enforce the safety boundary: the only capabilities available to the model are the four read-only tool schemas.

**Why the eight-call cap.** A real incident often needs a handful of queries, but an unbounded loop invites repetition, cost, and latency, and it gives a confused model an unlimited chance to drift. The cap forces the agent to synthesize from what it has, makes worst-case behavior predictable, and ensures the final report is produced by the loop rather than depending on the model choosing to stop. Eight is a deliberate starting budget for these four tools; it is the default in `agent.run_agent`, not a hidden model instruction.

**Why mock mode exists.** Reviewers, CI, and anyone offline need to exercise the full agent loop and report contract without an API key or network access. The mock provider is a deterministic test double: it follows a scripted tool sequence for the bundled samples and assembles its evidence and runbook references from the actual tool results. That makes the demo reproducible, lets the test suite assert tool use and report fields, and proves the loop, redaction, and rendering work independently of any LLM. It is not a claim of model quality; it is the foundation the real provider plugs into. Running `sift analyze` against a real log is still a model-dependent activity, and the mock should not be used as a production triage oracle.

## Development and tests

```bash
python -m pip install -e '.[dev]'
pytest -q
ruff check src tests
```

The suite covers redaction patterns, log parsing, each tool function, the agent loop against the mock provider (including the eight-call cap and redaction before the LLM), report rendering and validation, and CLI smoke tests for all three bundled samples in mock mode. The tests run offline and do not require an Anthropic key.

### Bundled samples

| Incident | Log | Runbook | Signal |
| --- | --- | --- | --- |
| OOM-killed JVM | `samples/oom-jvm.log` | `samples/runbooks/oom-jvm.md` | Memory climb, `OutOfMemoryError`, kernel OOM kill |
| Expired TLS upstream certificate | `samples/tls-502.log` | `samples/runbooks/tls-cert-502.md` | Handshake failures, cascading 502s |
| Database disk full | `samples/disk-full-wal.log` | `samples/runbooks/disk-full-wal.md` | WAL write failures, then connection refusals |

Each sample is 150–300 lines with routine noise, plausible hostnames and PIDs, and a clear incident timeline. The runbooks contain symptom, diagnosis, remediation, and escalation sections.

## Talking points

- **The problem:** on-call engineers still face the same core problem with more data, not less: a large, noisy log and a need to find the one failure that explains customer impact quickly. sift is a focused triage assistant that turns raw logs into a structured, evidence-backed starting point rather than another dashboard to click through.
- **The agent/tool-use design:** instead of asking a model to freestyle a verdict from a raw blob, sift exposes four real, read-only tools with schemas and runs a bounded loop: extract distinct errors, correlate a service, pull the relevant runbook section, and summarize the timeline. The model directs the investigation, the tools produce deterministic evidence, and the loop enforces an eight-call cap before producing a structured report.
- **The safety model:** sift never executes commands or mutates systems. The capability boundary is in the tool layer, not just the prompt; redaction happens at ingest before parsing, tool use, model calls, and reports; and the final artifact is advice for a human to verify and act on. Runbooks are suggestions, not auto-remediation.
- **The offline-testability decision:** the mock provider is a deliberate engineering choice, not a shortcut. It follows a scripted tool sequence against the bundled samples and assembles its evidence and runbook references from actual tool results, so `sift demo` and the entire pytest suite run with no API key and no network. That makes the agent loop, redaction, tool contracts, and report schema reproducible in CI and reviewable by anyone, while a real Anthropic provider can be dropped in behind the same interface.
- **What v2 would add:** a `kubectl logs` and journald source with structured parsing, Slack/webhook output with severity routing and acknowledgement flows, and an evaluation harness that replays the sample corpus plus real incidents to measure triage quality, tool-call efficiency, and report faithfulness—along with a broader redaction test suite and optional write-adjacent approval workflows that still require explicit human consent.