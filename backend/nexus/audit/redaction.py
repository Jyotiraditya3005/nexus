"""
Secret/PII redaction.

Applied to every audit detail, API response, tool result and error message.
This is pattern matching (sensitive key names plus common secret formats), not
a full DLP system: an unusual secret under an innocuous name can get through.
"""
from __future__ import annotations

import re
from typing import Any

SENSITIVE_KEY_PATTERN = re.compile(
    r"(passw(or)?d|passwd|secret|token|api[_-]?key|authorization|\bauth\b|^auth[_-]|[_-]auth$|"
    r"credential|private[_-]?key|\bssn\b|social[_-]?security|credit[_-]?card|card[_-]?number|\bcvv\b)",
    re.IGNORECASE,
)

REDACTED = "***REDACTED***"

VALUE_PATTERNS = [
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.DOTALL),
    re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE),
    re.compile(r"\b(?:sk|pk|rk|nexus)[_-][A-Za-z0-9_\-]{16,}"),
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})"),
    re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}"),
    re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]*"),
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
]
DSN_PATTERN = re.compile(r"(\b[a-z][a-z0-9+.\-]*://[^\s:/@]+:)[^\s@/]+(@)", re.IGNORECASE)
CARD_PATTERN = re.compile(r"(?<!\d)\d(?:[ -]?\d){12,18}(?!\d)")


def _luhn(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return total % 10 == 0


def _redact_card(match: re.Match) -> str:
    digits = re.sub(r"\D", "", match.group())
    return REDACTED if _luhn(digits) else match.group()


def redact_text(value: str) -> str:
    for pattern in VALUE_PATTERNS:
        value = pattern.sub(REDACTED, value)
    value = DSN_PATTERN.sub(rf"\1{REDACTED}\2", value)
    return CARD_PATTERN.sub(_redact_card, value)


def redact(data: Any) -> Any:
    if isinstance(data, dict):
        return {
            k: REDACTED if SENSITIVE_KEY_PATTERN.search(str(k)) and v not in (None, "") else redact(v)
            for k, v in data.items()
        }
    if isinstance(data, (list, tuple)):
        return [redact(v) for v in data]
    if isinstance(data, str):
        return redact_text(data)
    return data


def contains_sensitive(data: Any) -> bool:
    return redact(data) != (list(data) if isinstance(data, tuple) else data)


def safe_error(exc: BaseException | str, limit: int = 1000) -> str:
    """An exception message that is fit to store and show."""
    return redact_text(str(exc) or type(exc).__name__).replace("\x00", "")[:limit]
