"""Findings, reports and the severity enum everything else is built on."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Severity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


@dataclass
class Finding:
    id: str
    title: str
    description: str
    severity: Severity
    recommendation: str
    # What to actually do about it: the steps in order, then the commands to
    # run. Both are optional, because an inventory finding has nothing to fix.
    steps: list[str] = field(default_factory=list)
    commands: list[str] = field(default_factory=list)
    details: dict = field(default_factory=dict)
    module: str = ""
    # Where else this is written up. ATT&CK technique ids, because they are
    # stable, they are checkable, and they say what an attacker does with the
    # thing rather than restating the finding. Not every finding has one.
    references: list[str] = field(default_factory=list)
    # Somebody decided to live with this one. It keeps its severity and its
    # place in the report, and stops counting towards the score: an accepted
    # finding that vanished would be a config file that edits reality.
    accepted: bool = False
    accepted_reason: str = ""
    accepted_until: str = ""

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity.value,
            "recommendation": self.recommendation,
            "steps": self.steps,
            "commands": self.commands,
            "details": self.details,
            "module": self.module,
            "references": self.references,
            "accepted": self.accepted,
            "accepted_reason": self.accepted_reason,
            "accepted_until": self.accepted_until,
        }


@dataclass
class ModuleRun:
    """What one module did: how long it took, what it found, whether it survived.

    The terminal draws this while the audit runs and again underneath the
    findings, and it goes into the JSON, so a pipeline can tell a module that
    found nothing from a module that never ran.
    """

    name: str
    duration_seconds: float
    finding_count: int = 0
    failed: bool = False
    error: str = ""

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "duration_seconds": self.duration_seconds,
            "finding_count": self.finding_count,
            "failed": self.failed,
            "error": self.error,
        }


@dataclass
class AuditReport:
    hostname: str
    os: str
    audit_date: str
    duration_seconds: float
    findings: list[Finding] = field(default_factory=list)
    score: int = 100
    score_breakdown: dict = field(default_factory=dict)
    modules: list[ModuleRun] = field(default_factory=list)

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: SEVERITY_ORDER.get(f.severity, 99))

    def count_by_severity(self) -> dict[str, int]:
        counts: dict[str, int] = {s.value: 0 for s in Severity if s != Severity.INFO}
        for f in self.findings:
            if f.accepted:
                continue
            if f.severity != Severity.INFO and f.severity.value in counts:
                counts[f.severity.value] += 1
        return counts

    def accepted_findings(self) -> list[Finding]:
        return [f for f in self.sorted_findings() if f.accepted]

    def open_findings(self) -> list[Finding]:
        return [f for f in self.sorted_findings() if not f.accepted]

    def to_dict(self) -> dict:
        return {
            "hostname": self.hostname,
            "os": self.os,
            "audit_date": self.audit_date,
            "duration_seconds": self.duration_seconds,
            "findings": [f.to_dict() for f in self.sorted_findings()],
            "score": self.score,
            "score_breakdown": self.score_breakdown,
            "counts": self.count_by_severity(),
            "modules": [m.to_dict() for m in self.modules],
        }
