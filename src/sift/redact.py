"""Secret redaction for log text.

Redaction happens at ingest, before logs are parsed for tools, sent to a model,
or written into a report. The patterns intentionally favor failing closed: a
recognized credential assignment or key token is replaced even when surrounding
formatting is unusual.
"""

from __future__ import annotations

import re

REDACTED = "[REDACTED]"

_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]{0,32}PRIVATE KEY-----.*?-----END [A-Z0-9 ]{0,32}PRIVATE KEY-----",
    re.DOTALL | re.IGNORECASE,
)

_BEARER_RE = re.compile(r"(?i)\b(Bearer\s+)([A-Za-z0-9\-._~+/]+=*)")

_BASIC_RE = re.compile(r"(?i)\b(Basic\s+)[A-Za-z0-9+/=]+")

_CREDENTIAL_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|secret[_-]?key|client[_-]?secret|api[_-]?key|apikey|"
    r"access[_-]?token|auth[_-]?token|aws[_-]?secret[_-]?access[_-]?key|"
    r"aws[_-]?access[_-]?key[_-]?id|token)\b(\s*[:=]\s*)"
    r"(?:\"([^\"]*)\"|'([^']*)'|([^\s,;&\"']))+"
)

_AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_GITHUB_TOKEN_RE = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,})\b")
_SLACK_TOKEN_RE = re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")
_OPENAI_KEY_RE = re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_-]{20,}\b")
_GOOGLE_KEY_RE = re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")
_GITLAB_TOKEN_RE = re.compile(r"\bglpat-[A-Za-z0-9_-]{15,}\b")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_URL_CREDENTIAL_RE = re.compile(
    r"\b([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+):[^/\s@]+@"
)


def _redact_assignment(match: re.Match[str]) -> str:
    quoted = match.group(3)
    if quoted is not None:
        return f'{match.group(1)}{match.group(2)}"{REDACTED}"'
    single = match.group(4)
    if single is not None:
        return f"{match.group(1)}{match.group(2)}'{REDACTED}'"
    return f"{match.group(1)}{match.group(2)}{REDACTED}"


def redact(text: str) -> str:
    """Return *text* with common secrets replaced by ``[REDACTED]``."""

    if not text:
        return text

    text = _PRIVATE_KEY_RE.sub(REDACTED, text)
    text = _URL_CREDENTIAL_RE.sub(rf"\1:{REDACTED}@", text)
    text = _JWT_RE.sub(REDACTED, text)
    text = _BEARER_RE.sub(rf"\1{REDACTED}", text)
    text = _BASIC_RE.sub(rf"\1{REDACTED}", text)
    text = _CREDENTIAL_RE.sub(_redact_assignment, text)
    text = _AWS_KEY_RE.sub(REDACTED, text)
    text = _GITLAB_TOKEN_RE.sub(REDACTED, text)
    text = _GITHUB_TOKEN_RE.sub(REDACTED, text)
    text = _SLACK_TOKEN_RE.sub(REDACTED, text)
    text = _OPENAI_KEY_RE.sub(REDACTED, text)
    text = _GOOGLE_KEY_RE.sub(REDACTED, text)
    return text
