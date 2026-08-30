"""Turns a pile of findings into a score out of 100."""

from __future__ import annotations

from .models import AuditReport, Finding, Severity

PENALTIES = {
    Severity.CRITICAL: 20,
    Severity.HIGH: 10,
    Severity.MEDIUM: 5,
    Severity.LOW: 2,
}

# Capped per severity, otherwise one chatty check floors the score on its own:
# twenty world-writable files in /tmp is one problem, not twenty.
MAX_PENALTIES = {
    Severity.CRITICAL: 40,
    Severity.HIGH: 30,
    Severity.MEDIUM: 20,
    Severity.LOW: 10,
}

MODULES = ["system", "network", "auth", "files", "hardening", "secrets", "containers"]


def compute_score(findings: list[Finding]) -> int:
    penalty = 0
    accumulated: dict[Severity, int] = {s: 0 for s in PENALTIES}

    for f in findings:
        # An accepted finding is one somebody looked at and decided to live
        # with. It stays in the report; what it stops doing is moving a number
        # they cannot then move back.
        if f.accepted:
            continue
        if f.severity in PENALTIES:
            accumulated[f.severity] += PENALTIES[f.severity]

    for sev, total in accumulated.items():
        penalty += min(total, MAX_PENALTIES[sev])

    return max(0, 100 - penalty)


def compute_breakdown(findings: list[Finding]) -> dict[str, int]:
    breakdown: dict[str, int] = {}
    for module in MODULES:
        module_findings = [f for f in findings if f.module == module]
        breakdown[module] = compute_score(module_findings)
    return breakdown


def calculate_scores(report: AuditReport) -> None:
    report.score = compute_score(report.findings)
    report.score_breakdown = compute_breakdown(report.findings)
