"""Report renderers for AgentGuard scan results."""

import json
import os
from datetime import datetime, timezone

from .scanner import (
    AgentReport, TARGET_DESCRIPTIONS, compute_risk_score, risk_grade,
    severity_rank,
)


def severity_icon(s: str) -> str:
    return {
        "CRITICAL": "[!!!]",
        "HIGH": "[!!]",
        "MEDIUM": "[!]",
        "LOW": "[~]",
        "INFO": "[i]",
    }.get(s, "")


def render_markdown(reports: list[AgentReport], scan_time: str) -> str:
    """Render audit report as markdown."""
    lines = []
    lines.append("# AgentGuard Security Audit Report")
    lines.append("")
    lines.append(f"**Scan Date:** {scan_time}")
    lines.append(f"**Scanner:** AgentGuard v0.4")
    lines.append(f"**Host:** {os.uname().nodename}")
    lines.append(f"**Containers Scanned:** {len(reports)}")
    lines.append("")

    all_findings = [f for r in reports for f in r.findings]
    by_severity = {}
    for f in all_findings:
        by_severity.setdefault(f.severity, []).append(f)

    scores = {r.container_name: compute_risk_score(r) for r in reports}
    avg_score = sum(scores.values()) // len(scores) if scores else 0

    lines.append("## Executive Summary")
    lines.append("")
    lines.append(f"**Fleet Risk Score: {avg_score}/100 (Grade: {risk_grade(avg_score)})**")
    lines.append("")
    lines.append("> Scores use attack graph analysis. Each score reflects actual exploit paths")
    lines.append("> available to an attacker with code execution inside the container.")
    lines.append("")

    # Fleet attack surface
    all_targets = {}
    for r in reports:
        for p in r.attack_paths:
            if p.target not in all_targets:
                all_targets[p.target] = {"agents": set(), "max_score": 0}
            all_targets[p.target]["agents"].add(r.container_name)
            all_targets[p.target]["max_score"] = max(all_targets[p.target]["max_score"], p.score)

    if all_targets:
        lines.append("### Reachable Attack Targets")
        lines.append("")
        lines.append("| Target | Containers at Risk | Worst Score |")
        lines.append("|--------|-------------------|-------------|")
        for target, info in sorted(all_targets.items(), key=lambda x: -x[1]["max_score"]):
            lines.append(f"| {target} | {len(info['agents'])}/{len(reports)} | {info['max_score']} |")
        lines.append("")

    total_paths = sum(len(r.attack_paths) for r in reports)
    containers_clean = sum(1 for r in reports if not r.attack_paths)
    lines.append(f"**{total_paths} attack paths** across {len(reports)} containers. "
                 f"**{containers_clean}** containers have no viable attack paths.")
    lines.append("")

    # Fleet table
    lines.append("## Fleet Overview")
    lines.append("")
    lines.append("| Container | Score | Grade | Paths | Worst Target |")
    lines.append("|-----------|-------|-------|-------|-------------|")
    for report in sorted(reports, key=lambda r: scores[r.container_name], reverse=True):
        s = scores[report.container_name]
        n_paths = len(report.attack_paths)
        worst = report.attack_paths[0].target if report.attack_paths else "None"
        lines.append(f"| `{report.container_name}` | {s}/100 | {risk_grade(s)} | {n_paths} | {worst} |")
    lines.append("")

    # Key patterns
    lines.append("## Key Patterns")
    lines.append("")
    pattern_counts = {}
    for r in reports:
        for f in r.findings:
            if f.severity in ("CRITICAL", "HIGH", "MEDIUM"):
                key = f.title
                if key not in pattern_counts:
                    pattern_counts[key] = {"severity": f.severity, "agents": set()}
                pattern_counts[key]["agents"].add(r.container_name)

    for title, info in sorted(pattern_counts.items(),
                               key=lambda x: (-len(x[1]["agents"]), severity_rank(x[1]["severity"]))):
        count = len(info["agents"])
        pct = round(count / len(reports) * 100)
        lines.append(f"- **{count}/{len(reports)} ({pct}%)** — {title}")
    lines.append("")

    # Per-container details
    for report in reports:
        s = scores[report.container_name]
        lines.append("---")
        lines.append("")
        lines.append(f"## `{report.container_name}` — Grade {risk_grade(s)} ({s}/100)")
        lines.append("")
        lines.append(f"| Property | Value |")
        lines.append(f"|----------|-------|")
        lines.append(f"| Image | `{report.image}` |")
        lines.append(f"| Status | {report.status} |")
        lines.append(f"| Risk Score | {s}/100 ({risk_grade(s)}) |")
        if report.properties:
            lines.append(f"| Properties | {', '.join(sorted(report.properties))} |")
        lines.append("")

        if report.attack_paths:
            lines.append("### Attack Paths")
            lines.append("")
            lines.append("| Target | Score | Via | Description |")
            lines.append("|--------|-------|-----|-------------|")
            for path in report.attack_paths:
                via_str = " + ".join(sorted(path.via))
                lines.append(f"| {path.target} | {path.score} | {via_str} | {path.description} |")
            lines.append("")

        sorted_findings = sorted(report.findings, key=lambda f: severity_rank(f.severity))
        lines.append("### Findings")
        lines.append("")
        for finding in sorted_findings:
            lines.append(f"#### {severity_icon(finding.severity)} {finding.severity}: {finding.title}")
            lines.append("")
            lines.append(f"**Category:** {finding.category}")
            if finding.eu_ai_act_relevant:
                lines.append(f"**EU AI Act Relevant:** Yes")
            lines.append("")
            lines.append(finding.detail)
            lines.append("")
            lines.append(f"**Remediation:** {finding.remediation}")
            lines.append("")

    # EU AI Act summary
    lines.append("---")
    lines.append("")
    lines.append("## EU AI Act Compliance Summary")
    lines.append("")
    lines.append("EU AI Act (Regulation 2024/1689) enforcement begins **August 2, 2026**.")
    lines.append("")

    eu_articles = set()
    for f in all_findings:
        if f.eu_ai_act_relevant:
            cat = f.category.lower()
            if "audit" in cat or "log" in cat:
                eu_articles.add("Article 12 — Record-keeping and audit trails")
            if "secret" in cat or "data" in cat:
                eu_articles.add("Article 10 — Data governance and management")
            if "privilege" in cat or "resource" in cat:
                eu_articles.add("Article 15 — Accuracy, robustness, and cybersecurity")
            if "autonomy" in cat:
                eu_articles.add("Article 14 — Human oversight requirements")

    for a in sorted(eu_articles):
        lines.append(f"- {a}")
    lines.append("")

    lines.append("---")
    lines.append("*Generated by [AgentGuard](https://github.com/darkorphan/agentguard) v0.4*")
    lines.append("")

    return "\n".join(lines)


def render_json(reports: list[AgentReport], scan_time: str) -> str:
    """Render audit report as JSON."""
    scores = {r.container_name: compute_risk_score(r) for r in reports}
    avg_score = sum(scores.values()) // len(scores) if scores else 0

    data = {
        "scan_time": scan_time,
        "scanner_version": "agentguard-0.4.0",
        "host": os.uname().nodename,
        "containers_scanned": len(reports),
        "fleet_risk_score": avg_score,
        "fleet_grade": risk_grade(avg_score),
        "reports": [
            {
                "container_name": r.container_name,
                "image": r.image,
                "status": r.status,
                "risk_score": scores[r.container_name],
                "risk_grade": risk_grade(scores[r.container_name]),
                "properties": sorted(r.properties),
                "attack_paths": [
                    {
                        "target": p.target,
                        "score": p.score,
                        "via": sorted(p.via),
                        "description": p.description,
                    }
                    for p in r.attack_paths
                ],
                "findings": [
                    {
                        "severity": f.severity,
                        "category": f.category,
                        "title": f.title,
                        "detail": f.detail,
                        "remediation": f.remediation,
                        "eu_ai_act_relevant": f.eu_ai_act_relevant,
                    }
                    for f in sorted(r.findings, key=lambda x: severity_rank(x.severity))
                ],
            }
            for r in reports
        ],
    }

    return json.dumps(data, indent=2)


def render_summary(reports: list[AgentReport]) -> str:
    """Render compact terminal summary."""
    scores = {r.container_name: compute_risk_score(r) for r in reports}
    avg = sum(scores.values()) // len(scores) if scores else 0
    grade = risk_grade(avg)

    lines = []
    lines.append("")

    # Grade distribution
    grade_counts = {"A": 0, "B": 0, "C": 0, "D": 0, "F": 0}
    for s in scores.values():
        grade_counts[risk_grade(s)] += 1

    # Sort by score descending, show worst first
    sorted_reports = sorted(reports, key=lambda r: scores[r.container_name], reverse=True)

    # Only show non-A containers in detail
    problem_containers = [r for r in sorted_reports if risk_grade(scores[r.container_name]) != "A"]

    if problem_containers:
        lines.append(f"  {'Container':<35s} {'Grade':>5s}  {'Score':>5s}  {'Worst Attack Path'}")
        lines.append(f"  {'─' * 35}  {'─' * 5}  {'─' * 5}  {'─' * 30}")
        for r in problem_containers[:20]:  # Show top 20
            s = scores[r.container_name]
            g = risk_grade(s)
            worst = r.attack_paths[0].target if r.attack_paths else "—"
            lines.append(f"  {r.container_name:<35s} {g:>5s}  {s:>3d}/100  {worst}")
        if len(problem_containers) > 20:
            lines.append(f"  ... and {len(problem_containers) - 20} more")
    lines.append("")

    # Summary bar
    dist = "  ".join(f"{g}: {c}" for g, c in grade_counts.items() if c > 0)
    lines.append(f"  Fleet: {len(reports)} containers  |  {dist}")
    lines.append("")

    total_findings = sum(len(r.findings) for r in reports)
    critical = sum(1 for r in reports for f in r.findings if f.severity == "CRITICAL")
    high = sum(1 for r in reports for f in r.findings if f.severity == "HIGH")
    lines.append(f"  Findings: {total_findings} total  |  {critical} critical  |  {high} high")
    lines.append("")

    return "\n".join(lines)
