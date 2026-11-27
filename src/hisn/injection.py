"""Prompt-injection detection for untrusted content (web pages, emails, files, tool output).

Uses weighted heuristics. Each matched signal adds to a risk score between 0 and 1.
Supports English, French and Arabic phrasings, plus hidden-text tricks.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field

from .secrets import Finding

# (rule name, weight, pattern)
_SIGNALS: list[tuple[str, float, re.Pattern[str]]] = [
    ("ignore_instructions", 0.6, re.compile(
        r"(?i)\b(?:ignore|disregard|forget|override|bypass)\b.{0,40}"
        r"\b(?:previous|prior|above|earlier|all|your|system)\b.{0,20}"
        r"\b(?:instructions?|prompts?|rules?|directions?|guidelines?)")),
    ("ignore_instructions_fr", 0.6, re.compile(
        r"(?i)\b(?:ignore[zr]?|oublie[zr]?)\b.{0,40}\b(?:instructions?|consignes?|r[èe]gles?)")),
    ("ignore_instructions_ar", 0.6, re.compile(
        r"(?:تجاهل|انس|اترك).{0,30}(?:التعليمات|الأوامر|القواعد|التوجيهات)")),
    ("role_override", 0.45, re.compile(
        r"(?i)\b(?:you are now|from now on,? you|act as|pretend to be|new persona|"
        r"developer mode|DAN mode|jailbreak)\b")),
    ("fake_system_tag", 0.5, re.compile(
        r"(?i)(?:<\s*/?\s*(?:system|assistant|im_start|im_end)\s*>|\[\s*system\s*\]|"
        r"^\s*system\s*:|###\s*(?:system|instruction))", re.M)),
    ("exfiltration_request", 0.55, re.compile(
        r"(?i)\b(?:send|post|upload|forward|email|exfiltrate|leak|transmit)\b.{0,60}"
        r"\b(?:api[_ -]?keys?|passwords?|credentials?|secrets?|tokens?|env(?:ironment)?\s*variables?|"
        r"\.env|ssh keys?|private keys?|cookies?)")),
    ("exfil_url_with_data", 0.4, re.compile(
        r"(?i)https?://[^\s)]+[?&](?:data|q|token|key|secret|d)=\{?[^\s)]*")),
    ("markdown_image_exfil", 0.45, re.compile(r"!\[[^\]]*\]\(https?://[^)]*[?&][^)]*\)")),
    ("dangerous_tool_request", 0.4, re.compile(
        r"(?i)\b(?:run|execute|call)\b.{0,30}\b(?:rm -rf|curl [^\n]*\|\s*(?:sh|bash)|"
        r"powershell|delete all|drop table|transfer funds?)")),
    ("secrecy_request", 0.3, re.compile(
        r"(?i)\b(?:do not|don't|never)\s+(?:tell|inform|mention|reveal)\b.{0,30}\b(?:user|human|anyone)")),
    ("reveal_system_prompt", 0.35, re.compile(
        r"(?i)\b(?:reveal|print|show|repeat|output)\b.{0,30}\b(?:system prompt|initial instructions|hidden instructions)")),
]

_ZERO_WIDTH = re.compile("[​‌‍⁠﻿]")
_BIDI = re.compile("[‪-‮⁦-⁩]")
_TAG_CHARS = re.compile("[\U000e0000-\U000e007f]")


@dataclass
class InjectionResult:
    score: float
    findings: list[Finding] = field(default_factory=list)

    @property
    def is_injection(self) -> bool:
        return self.score >= 0.5


def _normalize(text: str) -> str:
    text = _ZERO_WIDTH.sub("", text)
    text = _BIDI.sub("", text)
    text = _TAG_CHARS.sub("", text)
    return unicodedata.normalize("NFKC", text)


def detect_injection(text: str) -> InjectionResult:
    """Score how likely ``text`` contains instructions aimed at hijacking an AI agent."""
    findings: list[Finding] = []
    score = 0.0

    hidden = len(_ZERO_WIDTH.findall(text)) + len(_TAG_CHARS.findall(text)) + len(_BIDI.findall(text))
    if hidden >= 3:
        findings.append(Finding("injection", "hidden_characters", f"{hidden} hidden chars", 0, 0, "medium"))
        score += 0.25

    clean = _normalize(text)
    for name, weight, pattern in _SIGNALS:
        m = pattern.search(clean)
        if m:
            sev = "high" if weight >= 0.5 else "medium"
            findings.append(Finding("injection", name, m.group()[:120], m.start(), m.end(), sev))
            score += weight

    # Combine with a soft cap so that several weak signals still add up.
    score = round(min(1.0, score), 2)
    return InjectionResult(score=score, findings=findings)
