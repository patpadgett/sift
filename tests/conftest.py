from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

SAMPLES = ROOT / "samples"
RUNBOOKS = SAMPLES / "runbooks"


def _read(name: str) -> str:
    return (SAMPLES / name).read_text(encoding="utf-8")


@pytest.fixture(scope="session")
def runbook_dir() -> Path:
    return RUNBOOKS


@pytest.fixture(scope="session")
def oom_log() -> str:
    return _read("oom-jvm.log")


@pytest.fixture(scope="session")
def tls_log() -> str:
    return _read("tls-502.log")


@pytest.fixture(scope="session")
def disk_log() -> str:
    return _read("disk-full-wal.log")