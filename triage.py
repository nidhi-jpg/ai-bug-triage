#!/usr/bin/env python3
"""Sort bug reports by severity with the Claude API.

    export ANTHROPIC_API_KEY=...
    python triage.py bugs.json                 # Claude
    python triage.py bugs.json --offline       # keyword baseline, no API
    python triage.py bugs.csv --format csv -o triaged.csv

Input: JSON list or CSV with columns id, title, body.
Output: the same reports with severity, component, is_security and a one-line
rationale, sorted most severe first.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import re
import sys
from dataclasses import asdict, dataclass
from typing import Any, Iterable

SEVERITIES = ["critical", "high", "medium", "low"]
DEFAULT_MODEL = os.environ.get("CLAUDE_MODEL", "claude-haiku-5-5")

SYSTEM_PROMPT = """You triage bug reports for a Linux distribution's package \
maintainers. For each report, choose one severity:

- critical: remote code execution, privilege escalation, data loss or
  corruption, or a crash in a network-facing service that an attacker can
  trigger.
- high: memory-safety bug or crash reachable from untrusted input, auth
  bypass, or a regression that breaks a core feature for most users.
- medium: crash or wrong result that needs unusual input or local access, or
  a feature broken for some users with a workaround.
- low: cosmetic issues, docs, log noise, minor performance.

Set is_security to true when the bug could be exploited, even if nobody has
written an exploit. Judge by the technical content, not by how loud the
reporter is. Keep the rationale to one sentence."""

TRIAGE_TOOL = {
    "name": "record_triage",
    "description": "Record the triage decision for one bug report.",
    "input_schema": {
        "type": "object",
        "properties": {
            "severity": {"type": "string", "enum": SEVERITIES},
            "component": {
                "type": "string",
                "description": "Short name of the affected component or package.",
            },
            "is_security": {"type": "boolean"},
            "rationale": {"type": "string", "description": "One sentence."},
        },
        "required": ["severity", "component", "is_security", "rationale"],
    },
}


@dataclass
class Triage:
    id: str
    title: str
    severity: str
    component: str
    is_security: bool
    rationale: str
    source: str  # "claude" or "offline"


# --------------------------------------------------------------------------- input


def load_reports(path: str) -> list[dict[str, str]]:
    """Read bug reports from a .json or .csv file (or '-' for JSON on stdin)."""
    if path == "-":
        data = json.load(sys.stdin)
    elif path.lower().endswith(".csv"):
        with open(path, newline="", encoding="utf-8") as fh:
            data = list(csv.DictReader(fh))
    else:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
    reports = []
    for i, row in enumerate(data):
        reports.append(
            {
                "id": str(row.get("id") or i + 1),
                "title": (row.get("title") or "").strip(),
                "body": (row.get("body") or row.get("description") or "").strip(),
            }
        )
    return reports


# --------------------------------------------------------------------------- triage


def triage_with_claude(report: dict[str, str], client: Any, model: str = DEFAULT_MODEL) -> Triage:
    """Ask Claude to fill the record_triage tool for one report."""
    msg = client.messages.create(
        model=model,
        max_tokens=400,
        system=SYSTEM_PROMPT,
        tools=[TRIAGE_TOOL],
        tool_choice={"type": "tool", "name": "record_triage"},
        messages=[
            {
                "role": "user",
                "content": f"<bug id=\"{report['id']}\">\n<title>{report['title']}</title>\n"
                f"<body>\n{report['body']}\n</body>\n</bug>",
            }
        ],
    )
    block = next(b for b in msg.content if getattr(b, "type", None) == "tool_use")
    out = block.input
    severity = out.get("severity", "medium")
    if severity not in SEVERITIES:
        severity = "medium"
    return Triage(
        id=report["id"],
        title=report["title"],
        severity=severity,
        component=str(out.get("component", "unknown")),
        is_security=bool(out.get("is_security", False)),
        rationale=str(out.get("rationale", "")).strip(),
        source="claude",
    )


_RULES = [
    ("critical", r"remote code execution|\brce\b|privilege escalation|data (loss|corruption)|root shell"),
    ("high", r"cve-\d{4}-\d+|segfault|segmentation fault|null pointer|use[- ]after[- ]free|"
             r"(heap|stack|buffer) overflow|out[- ]of[- ]bounds|auth(entication)? bypass|crash"),
    ("medium", r"regression|wrong (result|output)|hang|timeout|memory leak|fails? to"),
]
_SECURITY = re.compile(r"cve-|overflow|null pointer|use[- ]after|injection|bypass|exploit|"
                       r"out[- ]of[- ]bounds|privilege|rce\b", re.I)


def triage_offline(report: dict[str, str]) -> Triage:
    """Keyword baseline: no API call. Useful for tests and as a comparison."""
    text = f"{report['title']} {report['body']}".lower()
    severity = "low"
    for level, pattern in _RULES:
        if re.search(pattern, text):
            severity = level
            break
    m = re.match(r"\s*\[?([\w.+-]+)\]?\s*:", report["title"])
    return Triage(
        id=report["id"],
        title=report["title"],
        severity=severity,
        component=m.group(1) if m else "unknown",
        is_security=bool(_SECURITY.search(text)),
        rationale="keyword baseline",
        source="offline",
    )


def sort_by_severity(items: Iterable[Triage]) -> list[Triage]:
    return sorted(items, key=lambda t: (SEVERITIES.index(t.severity), not t.is_security, t.id))


# --------------------------------------------------------------------------- output


def write_output(results: list[Triage], fmt: str, fh) -> None:
    if fmt == "json":
        json.dump([asdict(r) for r in results], fh, indent=2)
        fh.write("\n")
    elif fmt == "csv":
        w = csv.DictWriter(fh, fieldnames=list(asdict(results[0]).keys()) if results else ["id"])
        w.writeheader()
        for r in results:
            w.writerow(asdict(r))
    else:
        for r in results:
            sec = " [SECURITY]" if r.is_security else ""
            fh.write(f"{r.severity.upper():8} #{r.id:<5} {r.component:<12} {r.title}{sec}\n")
            if r.rationale and r.source == "claude":
                fh.write(f"{'':8} -> {r.rationale}\n")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("input", help="bugs.json, bugs.csv, or - for JSON on stdin")
    ap.add_argument("--offline", action="store_true", help="use the keyword baseline, no API call")
    ap.add_argument("--model", default=DEFAULT_MODEL)
    ap.add_argument("--format", choices=["table", "json", "csv"], default="table")
    ap.add_argument("-o", "--output", help="write to a file instead of stdout")
    args = ap.parse_args(argv)

    reports = load_reports(args.input)
    if args.offline:
        results = [triage_offline(r) for r in reports]
    else:
        if not os.environ.get("ANTHROPIC_API_KEY"):
            print("ANTHROPIC_API_KEY is not set (or use --offline)", file=sys.stderr)
            return 2
        import anthropic  # imported here so --offline works without the SDK

        client = anthropic.Anthropic()
        results = []
        for r in reports:
            try:
                results.append(triage_with_claude(r, client, args.model))
            except Exception as exc:  # keep going; fall back for this report
                print(f"warning: #{r['id']} fell back to offline triage: {exc}", file=sys.stderr)
                results.append(triage_offline(r))

    results = sort_by_severity(results)
    if args.output:
        with open(args.output, "w", newline="", encoding="utf-8") as fh:
            write_output(results, args.format, fh)
    else:
        write_output(results, args.format, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
