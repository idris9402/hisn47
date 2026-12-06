"""Hisn47 (حصن) — a firewall for AI agents.

Blocks prompt injection, stops secret leaks and enforces tool-call policies.
"""
from .guard import CheckResult, Guard, HisnBlocked, current_run_id
from .injection import InjectionResult, detect_injection
from .policy import Decision, Policy
from .secrets import Finding, redact, scan_secrets

__version__ = "0.2.0"
__all__ = [
    "Guard", "HisnBlocked", "CheckResult", "Policy", "Decision",
    "current_run_id", "detect_injection", "InjectionResult", "scan_secrets", "redact", "Finding",
]
