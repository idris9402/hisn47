"""Secret leak detection: finds API keys, tokens and private data in text."""
from __future__ import annotations

import math
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class Finding:
    kind: str          # "secret" or "injection"
    rule: str          # rule name, e.g. "aws_access_key"
    match: str         # the matched text
    start: int
    end: int
    severity: str = "high"


# Well-known secret formats. Each pattern is precise to keep false positives low.
SECRET_PATTERNS: dict[str, re.Pattern[str]] = {
    "aws_access_key": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "github_token": re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b"),
    "github_fine_grained": re.compile(r"\bgithub_pat_[A-Za-z0-9_]{60,}\b"),
    "openai_key": re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{32,}\b"),
    "anthropic_key": re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{32,}\b"),
    "slack_token": re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}\b"),
    "stripe_key": re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,}\b"),
    "google_api_key": re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"),
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"),
    "private_key_block": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    "password_assignment": re.compile(
        r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|token)\s*[:=]\s*['\"]?([^\s'\"]{8,})"
    ),
    "credit_card": re.compile(r"\b(?:\d[ -]?){13,19}\b"),
    "iban": re.compile(r"\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){3,7}(?:\s?[A-Z0-9]{1,3})?\b"),
}


def _luhn_ok(number: str) -> bool:
    digits = [int(c) for c in number if c.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {c: s.count(c) for c in set(s)}
    return -sum((n / len(s)) * math.log2(n / len(s)) for n in freq.values())


_HIGH_ENTROPY = re.compile(r"\b[A-Za-z0-9+/_\-]{32,}={0,2}\b")


def scan_secrets(text: str, entropy_threshold: float = 4.5) -> list[Finding]:
    """Return all secrets found in ``text``."""
    findings: list[Finding] = []
    taken: list[tuple[int, int]] = []

    def overlaps(a: int, b: int) -> bool:
        return any(a < e and s < b for s, e in taken)

    for name, pattern in SECRET_PATTERNS.items():
        for m in pattern.finditer(text):
            if name == "credit_card" and not _luhn_ok(m.group()):
                continue
            if overlaps(m.start(), m.end()):
                continue
            findings.append(Finding("secret", name, m.group(), m.start(), m.end()))
            taken.append((m.start(), m.end()))

    # Generic catch-all: long random-looking strings.
    for m in _HIGH_ENTROPY.finditer(text):
        token = m.group()
        if overlaps(m.start(), m.end()):
            continue
        has_mix = any(c.isdigit() for c in token) and any(c.isalpha() for c in token)
        if has_mix and _entropy(token) >= entropy_threshold:
            findings.append(
                Finding("secret", "high_entropy_string", token, m.start(), m.end(), "medium")
            )
            taken.append((m.start(), m.end()))

    return sorted(findings, key=lambda f: f.start)


def redact(text: str, findings: list[Finding]) -> str:
    """Replace each secret with a placeholder such as [REDACTED:aws_access_key]."""
    out, last = [], 0
    for f in sorted(findings, key=lambda f: f.start):
        if f.start < last:
            continue
        out.append(text[last:f.start])
        out.append(f"[REDACTED:{f.rule}]")
        last = f.end
    out.append(text[last:])
    return "".join(out)
