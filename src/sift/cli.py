"""Command-line interface for sift."""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .agent import run_agent
from .paths import default_runbook_dir, default_sample_log
from .providers import AnthropicProvider, MockProvider, Provider, ProviderError
from .report import render


def _build_provider(name: str) -> Provider:
    if name == "mock":
        return MockProvider()
    if name == "anthropic":
        return AnthropicProvider()
    if name == "auto":
        if os.environ.get("ANTHROPIC_API_KEY"):
            return AnthropicProvider()
        return MockProvider()
    raise ProviderError(f"unknown provider: {name}")


def _read_log(source: str) -> str | None:
    if source == "-":
        return sys.stdin.read()
    path = Path(source).expanduser()
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        print(f"sift: cannot read {source}: {exc}", file=sys.stderr)
        return None


def _runbooks_argument(value: str | None) -> Path | None:
    if value is None:
        return None
    path = Path(value).expanduser()
    if not path.is_dir():
        print(f"sift: runbook directory not found: {path}", file=sys.stderr)
        return None
    return path


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sift",
        description=(
            "Read-only incident triage for Linux logs. sift never executes commands; "
            "it produces an evidence-backed report for a human to act on."
        ),
    )
    parser.add_argument("--version", action="version", version=f"sift {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    analyze = subparsers.add_parser("analyze", help="triage a log file or stdin")
    analyze.add_argument("logfile", metavar="LOG", help="path to a log file, or '-' for stdin")
    analyze.add_argument(
        "--runbooks",
        metavar="DIR",
        default=None,
        help="directory of markdown runbooks (default: bundled samples/runbooks)",
    )
    analyze.add_argument(
        "--format",
        choices=("md", "json"),
        default="md",
        help="output format (default: md)",
    )
    analyze.add_argument(
        "--provider",
        choices=("auto", "anthropic", "mock"),
        default="auto",
        help="LLM provider (default: auto, which uses Anthropic when a key is set)",
    )

    demo = subparsers.add_parser(
        "demo",
        help="run a bundled sample incident end-to-end with the mock provider",
    )
    demo.add_argument(
        "--sample",
        choices=("oom", "tls", "disk"),
        default="oom",
        help="bundled incident to run (default: oom)",
    )
    demo.add_argument(
        "--format",
        choices=("md", "json"),
        default="md",
        help="output format (default: md)",
    )
    demo.add_argument(
        "--provider",
        choices=("anthropic", "mock", "auto"),
        default="mock",
        help="LLM provider (default: mock, so the demo works offline)",
    )
    demo.add_argument(
        "--runbooks",
        metavar="DIR",
        default=None,
        help="directory of markdown runbooks (default: bundled samples/runbooks)",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    runbooks = Path(args.runbooks).expanduser() if args.runbooks else default_runbook_dir()
    if not runbooks.is_dir():
        print(f"sift: runbook directory not found: {runbooks}", file=sys.stderr)
        return 2

    if args.command == "demo":
        sample_files = {
            "oom": "oom-jvm.log",
            "tls": "tls-502.log",
            "disk": "disk-full-wal.log",
        }
        sample = default_sample_log(sample_files[args.sample])
        try:
            log_text = sample.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            print(f"sift: cannot read sample {sample}: {exc}", file=sys.stderr)
            return 2
    else:
        log_text = _read_log(args.logfile)
        if log_text is None:
            return 2

    try:
        provider = _build_provider(args.provider)
        report = run_agent(log_text, provider, str(runbooks))
    except ProviderError as exc:
        print(f"sift: {exc}", file=sys.stderr)
        return 2

    sys.stdout.write(render(report, args.format))
    return 0