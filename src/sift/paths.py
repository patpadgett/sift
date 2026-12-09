"""Log file locations and small path helpers.

The repository keeps canonical samples at ``samples/`` next to the source tree.
The default lookup also respects ``SIFT_RUNBOOKS`` and ``SIFT_SAMPLES`` so a
non-editable install can point sift at its own copy of the assets.
"""

from __future__ import annotations

import os
from pathlib import Path

_SRC_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _SRC_DIR.parents[1]


def _candidates(*parts: str) -> list[Path]:
    return [
        Path.cwd().joinpath(*parts),
        _REPO_ROOT.joinpath(*parts),
        _SRC_DIR.joinpath(*parts),
    ]


def default_runbook_dir() -> Path:
    """Return the directory containing bundled markdown runbooks."""

    env = os.environ.get("SIFT_RUNBOOKS")
    if env:
        return Path(env).expanduser()
    for candidate in _candidates("samples", "runbooks"):
        if candidate.is_dir():
            return candidate
    return _REPO_ROOT.joinpath("samples", "runbooks")


def default_sample_log(filename: str) -> Path:
    """Return the path to a bundled sample log, if it exists."""

    env = os.environ.get("SIFT_SAMPLES")
    if env:
        candidate = Path(env).expanduser() / filename
        if candidate.is_file():
            return candidate
    for candidate in _candidates("samples", filename):
        if candidate.is_file():
            return candidate
    return _REPO_ROOT.joinpath("samples", filename)