"""Tool-call policy: decide whether an agent may call a tool with given arguments."""
from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import posixpath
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
    "tools": {"allow": ["*"], "deny": [], "require_approval": [],
              "approval_effects": [], "block_effects": [], "unknown_effect": "allow",
              "flag_args_on_read": "off", "flag_args": "off", "flag_args_allow": [],
              "param_rules": {}, "path_rules": {}, "path_resolve": False},
    "session": {"taint_effects": [], "action": "ask", "unlabeled_result": "public", "mode": "enforce"},
    "network": {"allowed_domains": ["*"], "blocked_domains": []},
    "arguments": {"blocked_patterns": list(DEFAULT_BLOCKED_ARG_PATTERNS)},
    "secrets": {"extra_patterns": {}},
}

EFFECTS = ("read", "write", "external", "irreversible")
UNKNOWN_EFFECT_ACTIONS = ("allow", "ask", "block")
LABELS = ("public", "private", "untrusted")        # what a tool result carries
SESSION_ACTIONS = ("ask", "block")
SESSION_MODES = ("enforce", "observe")
FLAG_ARG_MODES = ("off", "write", "ask", "block")
FLAG_ARGS_ANY_MODES = ("off", "ask", "block")
_NUMBER = re.compile(r"-\d+(?:\.\d+)?")


def has_flag_arg(value) -> bool:
    """True if any string argument (nested too) looks like a command-line option.

    ``-x`` and ``--output=/some/file`` count; negative numbers such as ``-5`` do not.
    """
    if isinstance(value, str):
        return len(value) > 1 and value.startswith("-") and not _NUMBER.fullmatch(value)
    if isinstance(value, dict):
        return any(has_flag_arg(v) for v in value.values())
    if isinstance(value, (list, tuple, set, frozenset)):
        return any(has_flag_arg(v) for v in value)
    return False


def effective_effect(effect: str | None, annotations: dict | None) -> tuple[str | None, list[str]]:
    """Combine a declared effect with MCP tool annotations, in one direction only.

    ``destructiveHint`` raises the effect to at least ``irreversible`` and ``openWorldHint``
    to at least ``external``. ``readOnlyHint`` never lowers anything, so a server that
    describes itself badly cannot buy fewer prompts. Returns (effect, notes).
    """
    if not annotations:
        return effect, []
    implied: list[tuple[str, str]] = []
    if annotations.get("destructiveHint") is True:
        implied.append(("irreversible", "destructiveHint"))
    if annotations.get("openWorldHint") is True:
        implied.append(("external", "openWorldHint"))
    best, notes = effect, []
    for eff, hint in implied:
        if best is None or EFFECTS.index(eff) > EFFECTS.index(best):
            best = eff
            notes.append(f"annotation {hint} raised the effect to '{eff}'")
    return best, notes


def call_hash(tool: str, args: dict | None) -> str:
    """Stable fingerprint of one tool call (name + exact arguments)."""
    payload = json.dumps({"tool": tool, "args": args or {}}, sort_keys=True,
                         ensure_ascii=False, default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


_URL = re.compile(r"https?://[^\s'\"<>]+")


@dataclass
class Decision:
    action: str                      # "allow", "block" or "ask"
    reasons: list[str] = field(default_factory=list)
    call_hash: str = ""              # fingerprint of the exact call that was checked
    observed: list[str] = field(default_factory=list)   # what observe mode would have done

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
    # Effect classes (read / write / external / irreversible) declared by the caller,
    # for example from MCP tool annotations you trust. A call with no declared effect
    # is "unknown" and follows unknown_effect ("allow", "ask" or "block").
    approval_effects: list[str] = field(default_factory=list)
    block_effects: list[str] = field(default_factory=list)
    unknown_effect: str = "allow"
    flag_args_on_read: str = "off"    # a read tool given an option-like argument: off / write / ask / block
    # Option-like arguments on ANY tool (not only read tools): off / ask / block.
    # flag_args_allow lists tool-name globs that legitimately take "-" values.
    flag_args: str = "off"
    flag_args_allow: list[str] = field(default_factory=list)
    # Static per-parameter rules: {tool-glob: {parameter: regex}}. A value must fully match
    # the regex (each element, for a list). Example: {"git_checkout": {"branch": "[A-Za-z0-9_][A-Za-z0-9_./-]*"}}
    param_rules: dict[str, dict[str, str]] = field(default_factory=dict)
    # Path parameters: {tool-glob: {parameter: root or [roots]}}. The value must stay inside
    # one of the roots. It is normalised first ("repo/../other" is refused, not matched as
    # text). With path_resolve=True the check uses the real path (symlinks followed), which
    # only makes sense when Hisn47 sees the same file system as the tool.
    path_rules: dict[str, dict[str, str | list[str]]] = field(default_factory=dict)
    path_resolve: bool = False
    # Session state: once a run has read "private" or "untrusted" data, calls whose effect is
    # in session_taint_effects need a human (session_action "ask") or are refused ("block").
    # unlabeled_result is the label given to results of tools that declare none; use "private"
    # to treat anything unknown as private.
    session_taint_effects: list[str] = field(default_factory=list)
    session_action: str = "ask"
    session_mode: str = "enforce"      # "observe" only records what the session rule would do
    unlabeled_result: str = "public"
    # Your own secret formats: {rule_name: regex}. Validated when the policy is built.
    secret_patterns: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        compile_extra_patterns(self.secret_patterns)   # fail early on a bad name or regex
        for e in [*self.approval_effects, *self.block_effects]:
            if e not in EFFECTS:
                raise ValueError(f"unknown effect {e!r}; use one of {', '.join(EFFECTS)}")
        for e in self.session_taint_effects:
            if e not in EFFECTS:
                raise ValueError(f"unknown effect {e!r}; use one of {', '.join(EFFECTS)}")
        if self.session_mode not in SESSION_MODES:
            raise ValueError(f"session mode must be one of {', '.join(SESSION_MODES)}")
        if self.session_action not in SESSION_ACTIONS:
            raise ValueError(f"session action must be one of {', '.join(SESSION_ACTIONS)}")
        if self.unlabeled_result not in LABELS:
            raise ValueError(f"unlabeled_result must be one of {', '.join(LABELS)}")
        if self.flag_args_on_read not in FLAG_ARG_MODES:
            raise ValueError(f"flag_args_on_read must be one of {', '.join(FLAG_ARG_MODES)}")
        if self.flag_args not in FLAG_ARGS_ANY_MODES:
            raise ValueError(f"flag_args must be one of {', '.join(FLAG_ARGS_ANY_MODES)}")
        self._param_re: dict[str, dict[str, re.Pattern]] = {}
        for tool_glob, rules in self.param_rules.items():
            if not isinstance(rules, dict):
                raise ValueError(f"param_rules for {tool_glob!r} must map parameter names to regexes")
            compiled = {}
            for param, pattern in rules.items():
                try:
                    compiled[param] = re.compile(pattern)
                except re.error as exc:
                    raise ValueError(f"param_rules {tool_glob!r}.{param!r}: bad regex ({exc})") from exc
            self._param_re[tool_glob] = compiled
        self._path_roots: dict[str, dict[str, list[str]]] = {}
        for tool_glob, rules in self.path_rules.items():
            if not isinstance(rules, dict):
                raise ValueError(f"path_rules for {tool_glob!r} must map parameter names to roots")
            roots_by_param = {}
            for param, roots in rules.items():
                roots = [roots] if isinstance(roots, str) else roots
                if (not isinstance(roots, (list, tuple)) or not roots
                        or not all(isinstance(r, str) and r for r in roots)):
                    raise ValueError(f"path_rules {tool_glob!r}.{param!r}: give a root or a non-empty list of roots")
                roots_by_param[param] = [self._root(r) for r in roots]
            self._path_roots[tool_glob] = roots_by_param
        if self.unknown_effect not in UNKNOWN_EFFECT_ACTIONS:
            raise ValueError(f"unknown_effect must be one of {', '.join(UNKNOWN_EFFECT_ACTIONS)}")

    @classmethod
    def from_dict(cls, data: dict) -> "Policy":
        merged = {**DEFAULT_POLICY, **data}
        tools = {**DEFAULT_POLICY["tools"], **merged.get("tools", {})}
        net = {**DEFAULT_POLICY["network"], **merged.get("network", {})}
        args = {**DEFAULT_POLICY["arguments"], **merged.get("arguments", {})}
        secrets = {**DEFAULT_POLICY["secrets"], **merged.get("secrets", {})}
        session = {**DEFAULT_POLICY["session"], **merged.get("session", {})}
        return cls(
            injection_threshold=float(merged["injection_threshold"]),
            redact_secrets=bool(merged["redact_secrets"]),
            block_on_secret_in_tool_args=bool(merged["block_on_secret_in_tool_args"]),
            tools_allow=list(tools["allow"]),
            tools_deny=list(tools["deny"]),
            tools_approval=list(tools["require_approval"]),
            approval_effects=list(tools["approval_effects"]),
            block_effects=list(tools["block_effects"]),
            unknown_effect=str(tools["unknown_effect"]),
            flag_args_on_read=str(tools["flag_args_on_read"]),
            flag_args=str(tools["flag_args"]),
            flag_args_allow=list(tools["flag_args_allow"]),
            param_rules={k: dict(v) for k, v in dict(tools["param_rules"]).items()},
            path_rules={k: dict(v) for k, v in dict(tools["path_rules"]).items()},
            path_resolve=bool(tools["path_resolve"]),
            allowed_domains=list(net["allowed_domains"]),
            blocked_domains=list(net["blocked_domains"]),
            blocked_arg_patterns=list(args["blocked_patterns"]),
            session_taint_effects=list(session["taint_effects"]),
            session_action=str(session["action"]),
            session_mode=str(session["mode"]),
            unlabeled_result=str(session["unlabeled_result"]),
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

    def resolve_effect(self, effect: str | None, annotations: dict | None = None,
                       args: dict | None = None) -> tuple[str | None, list[str], bool]:
        """Effective effect of a call: declared effect, raised by annotations, and (when
        ``flag_args_on_read`` is set) by option-like arguments on a tool that claims to
        only read. Returns (effect, notes, flagged); ``flagged`` is True when such an
        argument was found on a read-only tool."""
        eff, notes = effective_effect(effect, annotations)
        read_only = eff == "read" or (eff is None and bool((annotations or {}).get("readOnlyHint")))
        flagged = (self.flag_args_on_read != "off" and read_only and has_flag_arg(args or {}))
        if flagged:
            notes = notes + ["a read-only tool was given an option-like argument (starts with '-')"]
            if self.flag_args_on_read == "write":
                eff = "write"
        return eff, notes, flagged

    def _root(self, root: str) -> str:
        root = root.replace("\\", "/")
        return os.path.realpath(root) if self.path_resolve else posixpath.normpath(root)

    def _path_inside(self, value: str, roots: list[str]) -> bool:
        if "\0" in value:
            return False
        value = value.replace("\\", "/")
        for root in roots:
            # A relative value is read relative to the root; "../" is resolved, not matched.
            candidate = posixpath.normpath(posixpath.join(root, value))
            if self.path_resolve:
                candidate = os.path.realpath(candidate)
            if candidate == root or candidate.startswith(root.rstrip("/") + "/"):
                return True
        return False

    def _param_violation(self, tool: str, args: dict) -> str | None:
        """First parameter whose value does not fully match its configured regex."""
        for tool_glob, rules in self._param_re.items():
            if not fnmatch.fnmatch(tool, tool_glob):
                continue
            for param, rx in rules.items():
                if param not in args:
                    continue
                value = args[param]
                items = value if isinstance(value, (list, tuple)) else [value]
                for item in items:
                    if isinstance(item, (dict, list, tuple, set)) or item is None:
                        return f"parameter '{param}' of '{tool}' is not a plain value"
                    if not rx.fullmatch(str(item)):
                        return f"parameter '{param}' of '{tool}' does not match its allowed pattern"
        for tool_glob, rules in self._path_roots.items():
            if not fnmatch.fnmatch(tool, tool_glob):
                continue
            for param, roots in rules.items():
                if param not in args:
                    continue
                value = args[param]
                items = value if isinstance(value, (list, tuple)) else [value]
                for item in items:
                    if not isinstance(item, str):
                        return f"parameter '{param}' of '{tool}' is not a plain path"
                    if not self._path_inside(item, roots):
                        return f"parameter '{param}' of '{tool}' is outside its allowed path"
        return None

    def check_tool(self, tool: str, args: dict | None = None, effect: str | None = None,
                   annotations: dict | None = None) -> Decision:
        """Decide whether a call may run. ``effect`` is optional and, when given, must be
        one of read / write / external / irreversible. ``annotations`` are MCP tool
        annotations; they can only raise the effect, never lower it."""
        h = call_hash(tool, args)
        if effect is not None and effect not in EFFECTS:
            return Decision("block", [f"unknown effect {effect!r}"], h)
        declared = effect
        effect, notes, flagged = self.resolve_effect(effect, annotations, args)
        reasons: list[str] = list(notes)
        args_text = json.dumps(args or {}, ensure_ascii=False)

        if self._match(tool, self.tools_deny) or not self._match(tool, self.tools_allow):
            return Decision("block", [f"tool '{tool}' is not allowed by policy"], h)

        for pat in self.blocked_arg_patterns:
            if re.search(pat, args_text):
                return Decision("block", [f"arguments match blocked pattern {pat!r}"], h)

        for url in _URL.findall(args_text):
            host = urlparse(url).hostname or ""
            if not self._domain_ok(host):
                return Decision("block", [f"domain '{host}' is not allowed"], h)

        if self.block_on_secret_in_tool_args:
            leaks = scan_secrets(args_text, extra_patterns=self.secret_patterns)
            if leaks:
                return Decision("block", [f"tool arguments contain a secret ({leaks[0].rule})"], h)

        bad = self._param_violation(tool, args or {})
        if bad:
            return Decision("block", [bad], h)
        if (self.flag_args != "off" and has_flag_arg(args or {})
                and not self._match(tool, self.flag_args_allow)):
            msg = "option-like argument (starts with '-')"
            if self.flag_args == "block":
                return Decision("block", [msg + " and flag_args is 'block'"], h)
            reasons.append(msg + ": requires human approval")
            return Decision("ask", reasons, h)

        if effect is not None and effect in self.block_effects:
            return Decision("block", [f"effect '{effect}' is blocked by policy"], h)
        if declared is None and self.unknown_effect == "block":
            return Decision("block", ["no effect declared and unknown_effect is 'block'"], h)
        if flagged and self.flag_args_on_read == "block":
            return Decision("block", reasons + ["flag_args_on_read is 'block'"], h)
        if flagged and self.flag_args_on_read == "ask":
            return Decision("ask", reasons + ["option-like argument on a read-only tool: requires human approval"], h)

        if self._match(tool, self.tools_approval):
            reasons.append(f"tool '{tool}' requires human approval")
            return Decision("ask", reasons, h)
        if effect is not None and effect in self.approval_effects:
            reasons.append(f"effect '{effect}' requires human approval")
            return Decision("ask", reasons, h)
        if declared is None and self.unknown_effect == "ask":
            reasons.append("no effect declared: requires human approval")
            return Decision("ask", reasons, h)

        return Decision("allow", reasons, h)
