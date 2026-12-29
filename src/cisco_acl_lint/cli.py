"""Command-line interface for cisco-acl-lint."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .formatters import format_json, format_sarif, format_text
from .parser import parse_config
from .rules import SEVERITY_ORDER, Finding, run_checks


def _collect_files(paths: list[str]) -> list[Path]:
    collected: list[Path] = []
    for raw in paths:
        p = Path(raw)
        if not p.exists():
            raise FileNotFoundError(f"Path not found: {raw}")
        if p.is_dir():
            for child in sorted(p.rglob("*")):
                if child.is_file() and child.suffix.lower() in (".cfg", ".conf", ".txt", ".ios"):
                    collected.append(child)
        else:
            collected.append(p)
    return collected


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cisco-acl-lint",
        description="Offline security & hygiene linter for Cisco IOS ACL, VLAN, and Trunk configs.",
    )
    parser.add_argument("paths", nargs="+", help="Config file(s) or directory(ies) to lint.")
    parser.add_argument(
        "--format",
        choices=("text", "json", "sarif"),
        default="text",
        help="Output format (default: text).",
    )
    parser.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "info", "none"),
        default="high",
        help="Exit non-zero if any finding meets or exceeds this severity (default: high).",
    )
    parser.add_argument(
        "--ignore",
        default="",
        help="Comma-separated rule IDs to ignore (e.g. ACL006,VLAN004).",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        files = _collect_files(args.paths)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if not files:
        print("error: no config files found.", file=sys.stderr)
        return 2

    ignore = {r.strip().upper() for r in args.ignore.split(",") if r.strip()}
    all_findings: list[Finding] = []

    for fpath in files:
        text = fpath.read_text(encoding="utf-8", errors="replace")
        cfg = parse_config(text, path=str(fpath))
        all_findings.extend(run_checks(cfg, ignore=ignore))

    if args.format == "json":
        print(format_json(all_findings))
    elif args.format == "sarif":
        print(format_sarif(all_findings))
    else:
        print(format_text(all_findings))

    if args.fail_on == "none":
        return 0
    threshold = SEVERITY_ORDER[args.fail_on]
    has_blocking = any(SEVERITY_ORDER.get(f.severity, 0) >= threshold for f in all_findings)
    return 1 if has_blocking else 0
