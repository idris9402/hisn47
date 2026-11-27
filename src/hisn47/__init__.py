"""Hisn47 (حصن) — a firewall for AI agents.

Blocks prompt injection, stops secret leaks and enforces tool-call policies.
"""
from .guard import CheckResult, Guard, HisnBlocked
from .injection import InjectionResult, detect_injection
from .policy import Decision, Policy
from .secrets import Finding, redact, scan_secrets

__version__ = "0.1.0"
__all__ = [
    "Guard", "HisnBlocked", "CheckResult", "Policy", "Decision",
    "detect_injection", "InjectionResult", "scan_secrets", "redact", "Finding",
]
