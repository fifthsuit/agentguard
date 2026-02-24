"""AgentGuard CLI — scan your AI agent fleet from the terminal."""

import argparse
import sys
from datetime import datetime, timezone

from .scanner import scan_fleet, compute_risk_score, risk_grade
from .report import render_markdown, render_json, render_summary


BANNER = """
  ┌─────────────────────────────────────────────┐
  │  AgentGuard — AI Agent Security Scanner     │
  │  v0.4 — Attack Graph Scoring                │
  └─────────────────────────────────────────────┘
"""


def cmd_scan(args):
    """Run a security scan."""
    print(BANNER, file=sys.stderr)

    filter_names = args.containers.split(",") if args.containers else None
    scan_time = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    print("  Discovering containers...", file=sys.stderr)
    reports = scan_fleet(
        filter_names=filter_names,
        scan_all=args.all,
    )

    if not reports:
        print("  No containers found matching agent patterns.", file=sys.stderr)
        print("  Try: agentguard scan --all  (scans all containers)", file=sys.stderr)
        sys.exit(1)

    print(f"  Scanning {len(reports)} containers...", file=sys.stderr)

    # Render output
    if args.format == "json":
        output = render_json(reports, scan_time)
    elif args.format == "markdown":
        output = render_markdown(reports, scan_time)
    else:
        output = render_markdown(reports, scan_time)

    if args.output:
        with open(args.output, "w") as f:
            f.write(output)
        print(f"  Report saved to {args.output}", file=sys.stderr)
    else:
        print(output)

    # Always print summary to stderr
    print(render_summary(reports), file=sys.stderr)

    # Grade banner
    scores = {r.container_name: compute_risk_score(r) for r in reports}
    avg = sum(scores.values()) // len(scores) if scores else 0
    grade = risk_grade(avg)
    grade_line = f"Fleet Grade: {grade}  ({avg}/100)"

    print(f"  ┌─────────────────────────────────────────────┐", file=sys.stderr)
    print(f"  │  {grade_line:<41s}  │", file=sys.stderr)
    print(f"  └─────────────────────────────────────────────┘", file=sys.stderr)
    print(file=sys.stderr)

    # Exit code reflects fleet health
    if avg >= 60:
        sys.exit(2)  # F grade
    elif avg >= 40:
        sys.exit(1)  # D grade
    else:
        sys.exit(0)


def cmd_grade(args):
    """Quick grade — just the letter, for CI pipelines."""
    filter_names = args.containers.split(",") if args.containers else None
    reports = scan_fleet(
        filter_names=filter_names,
        scan_all=args.all,
    )

    if not reports:
        print("?")
        sys.exit(1)

    scores = {r.container_name: compute_risk_score(r) for r in reports}
    avg = sum(scores.values()) // len(scores) if scores else 0
    print(risk_grade(avg))

    if avg >= 60:
        sys.exit(2)
    elif avg >= 40:
        sys.exit(1)
    else:
        sys.exit(0)


def main():
    parser = argparse.ArgumentParser(
        prog="agentguard",
        description="Security scanner for AI agent deployments",
    )
    subparsers = parser.add_subparsers(dest="command")

    # scan command
    scan_parser = subparsers.add_parser("scan", help="Run a security scan")
    scan_parser.add_argument("-o", "--output", help="Save report to file")
    scan_parser.add_argument("-f", "--format", choices=["markdown", "json"],
                             default="markdown", help="Output format (default: markdown)")
    scan_parser.add_argument("-c", "--containers", help="Comma-separated container names")
    scan_parser.add_argument("-a", "--all", action="store_true",
                             help="Scan ALL containers, not just AI agents")
    scan_parser.set_defaults(func=cmd_scan)

    # grade command
    grade_parser = subparsers.add_parser("grade", help="Quick fleet grade (A-F)")
    grade_parser.add_argument("-c", "--containers", help="Comma-separated container names")
    grade_parser.add_argument("-a", "--all", action="store_true",
                              help="Grade ALL containers")
    grade_parser.set_defaults(func=cmd_grade)

    args = parser.parse_args()

    if not args.command:
        # Default to scan --all for convenience
        args.command = "scan"
        args.all = True
        args.containers = None
        args.output = None
        args.format = "markdown"
        cmd_scan(args)
        return

    args.func(args)


if __name__ == "__main__":
    main()
