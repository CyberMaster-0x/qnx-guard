"""Command line interface for QNX Guard."""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .report import to_html, to_markdown
from .scanner import SEVERITY_ORDER, scan_path

__version__ = "1.0.0"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="qnx-guard",
        description="Static security and safety checker for QNX 8.0 C/C++ projects. "
                    "A host tool for QNX SDP 8.0 development; runs on Windows, macOS and Linux.")
    parser.add_argument("--version", action="version", version=f"qnx-guard {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Scan a file or directory and print a summary")
    scan.add_argument("path", help="C/C++ file or project directory to scan")
    scan.add_argument("--fail-on", choices=list(SEVERITY_ORDER), default=None,
                      help="Exit with code 1 if a finding at or above this severity exists (for CI)")
    scan.add_argument("--min-score", type=int, default=None,
                      help="Exit with code 1 if the safety score is below this value (for CI)")

    report = sub.add_parser("report", help="Scan and write a full Markdown or HTML report")
    report.add_argument("path", help="C/C++ file or project directory to scan")
    report.add_argument("--format", choices=["markdown", "html"], default="markdown")
    report.add_argument("--output", "-o", default=None,
                        help="Output file (default: print to stdout)")
    report.add_argument("--fail-on", choices=list(SEVERITY_ORDER), default=None,
                        help="Exit with code 1 if a finding at or above this severity exists (for CI)")
    return parser


def _print_summary(result) -> None:
    counts = result.counts()
    print(f"QNX Guard scan of {result.root}")
    print(f"Files scanned: {result.files_scanned} ({result.lines_scanned} lines)")
    print(f"Safety score: {result.score}/100 (grade {result.grade})")
    print(f"Findings: {len(result.findings)} "
          f"(critical {counts['critical']}, high {counts['high']}, "
          f"medium {counts['medium']}, low {counts['low']})")
    for f in result.findings:
        print(f"  [{f.severity.upper():8}] {f.path}:{f.line}  {f.rule}  {f.code}")


def _exit_code(result, fail_on, min_score=None) -> int:
    if min_score is not None and result.score < min_score:
        return 1
    if fail_on:
        threshold = SEVERITY_ORDER[fail_on]
        if any(SEVERITY_ORDER[f.severity] <= threshold for f in result.findings):
            return 1
    return 0


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if not Path(args.path).exists():
        print(f"error: path not found: {args.path}", file=sys.stderr)
        return 2
    result = scan_path(args.path)

    if args.command == "scan":
        _print_summary(result)
        return _exit_code(result, args.fail_on, args.min_score)

    text = to_html(result) if args.format == "html" else to_markdown(result)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
        print(f"Report written to {args.output} "
              f"(score {result.score}/100, {len(result.findings)} findings)")
    else:
        print(text)
    return _exit_code(result, args.fail_on)


if __name__ == "__main__":
    raise SystemExit(main())
