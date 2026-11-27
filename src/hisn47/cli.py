"""Command line: `hisn47 scan FILE` checks a file (or stdin) for injections and secrets."""
from __future__ import annotations

import argparse
import json
import sys

from . import __version__
from .guard import Guard


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="hisn47", description="Hisn47 — firewall for AI agents")
    p.add_argument("--version", action="version", version=f"hisn47 {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    scan = sub.add_parser("scan", help="scan text for prompt injection and secrets")
    scan.add_argument("file", nargs="?", help="file to scan (default: stdin)")
    scan.add_argument("--policy", help="path to a hisn47.toml policy file")
    scan.add_argument("--json", action="store_true", help="machine-readable output")

    args = p.parse_args(argv)
    text = open(args.file, encoding="utf-8").read() if args.file else sys.stdin.read()
    guard = Guard(args.policy)

    inbound = guard.check_input(text, source=args.file or "stdin")
    outbound = guard.check_output(text)
    findings = inbound.findings + outbound.findings
    safe = inbound.allowed and not outbound.findings

    if args.json:
        print(json.dumps({
            "safe": safe,
            "injection_score": inbound.score,
            "findings": [{"kind": f.kind, "rule": f.rule, "severity": f.severity,
                          "match": f.match if f.kind == "injection" else "***"} for f in findings],
        }, ensure_ascii=False, indent=2))
    else:
        print(f"Injection score: {inbound.score:.2f}")
        for f in findings:
            shown = f.match if f.kind == "injection" else f.match[:4] + "…"
            print(f"  [{f.severity.upper():6}] {f.kind:9} {f.rule:24} {shown}")
        print("RESULT: SAFE" if safe else "RESULT: UNSAFE")
    return 0 if safe else 1


if __name__ == "__main__":
    raise SystemExit(main())
