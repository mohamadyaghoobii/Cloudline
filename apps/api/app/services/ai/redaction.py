from __future__ import annotations

import re

PATTERNS = [
    re.compile(r"\b\d{12}\b"),
    re.compile(r"arn:aws:[^\s\"]+", re.IGNORECASE),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"),
    re.compile(r"/subscriptions/[0-9a-fA-F-]{36}", re.IGNORECASE),
]


def redact(text: str) -> tuple[str, int]:
    count = 0

    def _replace(_: re.Match[str]) -> str:
        nonlocal count
        count += 1
        return "[redacted]"

    for pattern in PATTERNS:
        text = pattern.sub(_replace, text)
    return text, count
