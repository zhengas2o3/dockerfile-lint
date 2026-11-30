"""Command-line interface for dockerfile-lint."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Dict, Iterable, List, Optional, Sequence, Set

from . import __version__
from .core import (
    RULES,
    RULES_BY_ID,
    SEVERITIES,
    SEVERITY_RANK,
    Finding,
    lint_document,
    parse_dockerfile,
)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dockerfile-lint",
        description=(
            "Statically lint Dockerfiles for security issues and Docker "
            "best-practice violations."
        ),
        epilog=(
            "Exit status: 0 when no findings meet the failure threshold, "
            "1 when they do, and 2 for usage or I/O errors."
        ),
    )
    parser.add_argument(
        "paths",
        nargs="*",
        metavar="FILE",
        help="Dockerfile(s) to lint, or '-' for stdin (default: Dockerfile)",
    )
    parser.add_argument(
        "--ignore",
        action="append",
        default=[],
        metavar="IDS",
        help="comma-separated rule IDs to suppress, e.g. DL005,DL011",
    )
    parser.add_argument(
        "--min-severity",
        choices=SEVERITIES,
        default="info",
        help="minimum severity to report (default: info)",
    )
    parser.add_argument(
        "--fail-on",
        choices=SEVERITIES,
        default="warning",
        help="minimum severity that causes exit code 1 (default: warning)",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="output format (default: text)",
    )
    parser.add_argument(
        "--list-rules",
        action="store_true",
        help="list built-in rules and exit",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    return parser


def _parse_ignored(values: Iterable[str]) -> Set[str]:
    ignored: Set[str] = set()
    for value in values:
        for rule_id in value.split(","):
            rule_id = rule_id.strip().upper()
            if rule_id:
                ignored.add(rule_id)
    return ignored


def _list_rules(output_format: str) -> None:
    if output_format == "json":
        payload = [
            {"id": rule.id, "severity": rule.severity, "title": rule.title}
            for rule in RULES
        ]
        print(json.dumps(payload, indent=2))
        return

    id_width = max(len(rule.id) for rule in RULES)
    severity_width = max(len(rule.severity) for rule in RULES)
    for rule in RULES:
        print(
            f"{rule.id:<{id_width}}  "
            f"{rule.severity:<{severity_width}}  "
            f"{rule.title}"
        )


def _read_source(path: str) -> str:
    if path == "-":
        return sys.stdin.read()
    with open(path, "r", encoding="utf-8-sig") as handle:
        return handle.read()


def _text_output(findings: Sequence[Finding]) -> str:
    return "\n".join(
        f"{finding.file}:{finding.line}: {finding.severity} "
        f"{finding.rule_id}: {finding.message}"
        for finding in findings
    )


def _json_output(findings: Sequence[Finding], file_count: int) -> str:
    counts: Dict[str, int] = {severity: 0 for severity in SEVERITIES}
    for finding in findings:
        counts[finding.severity] += 1

    payload = {
        "findings": [finding.to_dict() for finding in findings],
        "summary": {
            "files": file_count,
            "findings": len(findings),
            "info": counts["info"],
            "warning": counts["warning"],
            "error": counts["error"],
        },
    }
    return json.dumps(payload, indent=2)


def _effective_threshold(min_severity: str, fail_on: str) -> int:
    """A hidden finding can never cause a failure.

    The effective threshold is therefore the stricter of the reporting floor
    and the requested failure level.
    """

    return max(SEVERITY_RANK[min_severity], SEVERITY_RANK[fail_on])


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    ignored = _parse_ignored(args.ignore)
    unknown = ignored - set(RULES_BY_ID)
    if unknown:
        parser.error("unknown rule ID(s): " + ", ".join(sorted(unknown)))

    if args.list_rules:
        _list_rules(args.format)
        return 0

    paths: List[str] = list(args.paths) or ["Dockerfile"]
    if paths.count("-") > 1:
        parser.error("stdin ('-') can only be used once")

    findings: List[Finding] = []
    for path in paths:
        try:
            text = _read_source(path)
        except (OSError, UnicodeError) as exc:
            print(f"dockerfile-lint: error: {path}: {exc}", file=sys.stderr)
            return 2

        document = parse_dockerfile(text, path=path)
        findings.extend(
            lint_document(
                document,
                ignore=ignored,
                min_severity=args.min_severity,
            )
        )

    if args.format == "json":
        print(_json_output(findings, len(paths)))
    else:
        text_output = _text_output(findings)
        if text_output:
            print(text_output)

    threshold = _effective_threshold(args.min_severity, args.fail_on)
    if any(finding.rank >= threshold for finding in findings):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
