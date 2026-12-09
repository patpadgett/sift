# Changelog

All notable changes to this project are documented here. The format is based on
Keep a Changelog, and this project aims to follow Semantic Versioning.

## [Unreleased]

Merged best-of build, assembled from three independent implementations of the
same spec (see the comparative review that selected this base):

- Redaction now also covers JWTs, credentials embedded in URLs
  (`scheme://user:password@host`), and GitLab personal access tokens, with
  regression tests for each.
- The system prompt states an explicit P1–P4 severity rubric.
- `sift demo` accepts `--sample oom|tls|disk` to run any bundled incident.
- README gains a Limitations section and a note that log text is treated as
  data, not instructions.

## [0.1.0] - 2026-12-08

### Added

- Initial release of `sift`, an agentic incident-triage assistant for Linux logs.
- Read-only agent loop with `extract_errors`, `correlate`, `lookup_runbook`, and
  `summarize_timeline` tools, capped at eight tool calls.
- Secret redaction for passwords, bearer tokens, API keys, and private-key blocks
  before logs are parsed, tooled, or sent to a model.
- Deterministic mock provider and three bundled sample incidents with matching
  runbooks, so the demo and test suite run offline without an API key.
- Anthropic provider support through the official SDK when installed, with a raw
  HTTPS/httpx fallback.
- Markdown and JSON report rendering, a `sift` CLI, pytest coverage, and a
  GitHub Actions workflow for Python 3.11 and 3.12.