"""Output formatters for cisco-acl-lint (text, JSON, and SARIF 2.1.0)."""

from __future__ import annotations

import json
from collections import Counter

from . import __version__
from .rules import Finding

SARIF_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


def format_text(findings: list[Finding]) -> str:
    if not findings:
        return "✓ No issues found."

    lines: list[str] = []
    for f in findings:
        loc = f"{f.file}:{f.line}"
        lines.append(f"[{f.severity.upper():8}] {f.rule_id}  {loc}")
        lines.append(f"           {f.message}")
        if f.snippet:
            lines.append(f"           > {f.snippet}")
        lines.append(f"           hint: {f.hint}")
        lines.append("")

    counts = Counter(f.severity for f in findings)
    summary = ", ".join(f"{counts[s]} {s}" for s in ("critical", "high", "medium", "low", "info") if counts[s])
    lines.append(f"Found {len(findings)} issue(s): {summary}.")
    return "\n".join(lines)


def format_json(findings: list[Finding]) -> str:
    counts = Counter(f.severity for f in findings)
    payload = {
        "tool": "cisco-acl-lint",
        "version": __version__,
        "total": len(findings),
        "counts": dict(counts),
        "findings": [f.to_dict() for f in findings],
    }
    return json.dumps(payload, indent=2)


def format_sarif(findings: list[Finding]) -> str:
    rules_map: dict[str, dict] = {}
    results: list[dict] = []

    for f in findings:
        if f.rule_id not in rules_map:
            rules_map[f.rule_id] = {
                "id": f.rule_id,
                "shortDescription": {"text": f.message},
                "defaultConfiguration": {"level": SARIF_LEVEL.get(f.severity, "warning")},
                "help": {"text": f.hint},
            }
        results.append(
            {
                "ruleId": f.rule_id,
                "level": SARIF_LEVEL.get(f.severity, "warning"),
                "message": {"text": f"{f.message} Hint: {f.hint}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file.replace("\\", "/")},
                            "region": {"startLine": max(1, f.line)},
                        }
                    }
                ],
            }
        )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "cisco-acl-lint",
                        "version": __version__,
                        "informationUri": "https://github.com/buthainajamalmohsen/cisco-acl-lint",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)
