"""Tool-call policy: decide whether an agent may call a tool with given arguments."""
from __future__ import annotations

import fnmatch
import json
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from .secrets import compile_extra_patterns, scan_secrets

DEFAULT_BLOCKED_ARG_PATTERNS = [r"rm\s+-rf\s+/", r"(?i)drop\s+table", r"curl[^|]*\|\s*(?:ba)?sh"]

DEFAULT_POLICY = {
    "injection_threshold": 0.5,
    "redact_secrets": True,
    "block_on_secret_in_tool_args": True,
    "tools": {"allow": ["*"], "deny": [], "require_approval": []},
    "network": {"allowed_domains": ["*"], "blocked_domains": []},
    "arguments": {"blocked_patterns": list(DEFAULT_BLOCKED_ARG_PATTERNS)},
    "secrets": {"extra_patterns": {}},
}

_URL = re.compile(r"https?://[^\s'\"<>]+")


@dataclass
class Decision:
    action: str                      # "allow", "block" or "ask"
    reasons: list[str] = field(default_factory=list)

    @property
    def allowed(self) -> bool:
        return self.action == "allow"


@dataclass
class Policy:
    injection_threshold: float = 0.5
    redact_secrets: bool = True
    block_on_secret_in_tool_args: bool = True
    tools_allow: list[str] = field(default_factory=lambda: ["*"])
    tools_deny: list[str] = field(default_factory=list)
    tools_approval: list[str] = field(default_factory=list)
    allowed_domains: list[str] = field(default_factory=lambda: ["*"])
    blocked_domains: list[str] = field(default_factory=list)
    # Same safe defaults as Policy.default(): Policy() and Policy(tools_allow=...)
    # keep blocking dangerous arguments unless you explicitly pass a list.
    blocked_arg_patterns: list[str] = field(default_factory=lambda: list(DEFAULT_BLOCKED_ARG_PATTERNS))
    # Your own secret formats: {rule_name: regex}. Validated when the policy is built.
    secret_patterns: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        compile_extra_patterns(self.secret_patterns)   # fail early on a bad name or regex

    @classmethod
    def from_dict(cls, data: dict) -> "Policy":
        merged = {**DEFAULT_POLICY, **data}
        tools = {**DEFAULT_POLICY["tools"], **merged.get("tools", {})}
        net = {**DEFAULT_POLICY["network"], **merged.get("network", {})}
        args = {**DEFAULT_POLICY["arguments"], **merged.get("arguments", {})}
        secrets = {**DEFAULT_POLICY["secrets"], **merged.get("secrets", {})}
        return cls(
            injection_threshold=float(merged["injection_threshold"]),
            redact_secrets=bool(merged["redact_secrets"]),
            block_on_secret_in_tool_args=bool(merged["block_on_secret_in_tool_args"]),
            tools_allow=list(tools["allow"]),
            tools_deny=list(tools["deny"]),
            tools_approval=list(tools["require_approval"]),
            allowed_domains=list(net["allowed_domains"]),
            blocked_domains=list(net["blocked_domains"]),
            blocked_arg_patterns=list(args["blocked_patterns"]),
            secret_patterns=dict(secrets["extra_patterns"]),
        )

    @classmethod
    def load(cls, path: str | Path) -> "Policy":
        with open(path, "rb") as f:
            return cls.from_dict(tomllib.load(f))

    @classmethod
    def default(cls) -> "Policy":
        return cls.from_dict({})

    # ---- checks -------------------------------------------------------
    @staticmethod
    def _match(name: str, patterns: list[str]) -> bool:
        return any(fnmatch.fnmatchcase(name, p) for p in patterns)

    def _domain_ok(self, host: str) -> bool:
        host = host.lower()
        def hit(patterns: list[str]) -> bool:
            return any(p == "*" or host == p or host.endswith("." + p) or fnmatch.fnmatchcase(host, p)
                       for p in patterns)
        if hit([d for d in self.blocked_domains if d != "*"]):
            return False
        return hit(self.allowed_domains)

    def check_tool(self, tool: str, args: dict | None = None) -> Decision:
        reasons: list[str] = []
        args_text = json.dumps(args or {}, ensure_ascii=False)

        if self._match(tool, self.tools_deny) or not self._match(tool, self.tools_allow):
            return Decision("block", [f"tool '{tool}' is not allowed by policy"])

        for pat in self.blocked_arg_patterns:
            if re.search(pat, args_text):
                return Decision("block", [f"arguments match blocked pattern {pat!r}"])

        for url in _URL.findall(args_text):
            host = urlparse(url).hostname or ""
            if not self._domain_ok(host):
                return Decision("block", [f"domain '{host}' is not allowed"])

        if self.block_on_secret_in_tool_args:
            leaks = scan_secrets(args_text, extra_patterns=self.secret_patterns)
            if leaks:
                return Decision("block", [f"tool arguments contain a secret ({leaks[0].rule})"])

        if self._match(tool, self.tools_approval):
            reasons.append(f"tool '{tool}' requires human approval")
            return Decision("ask", reasons)

        return Decision("allow", reasons)
