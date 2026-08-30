"""Several machines' reports, read together.

There is still no server and no agent. Each machine writes its own JSON the way
it always did, and this reads a pile of them: `sysaudit merge *.json`. What it
adds over reading them one at a time is the column you cannot see from inside
one report — which problems are on every machine rather than on this one, and
which machine is the outlier.

Two things it is careful about. A report much older than the others in the pile
describes a machine as it was, not as it is, and is called out rather than
averaged in. And two reports of the same host are the same host: the newer one
wins, and the fact that it happened is reported, because a fleet view that
counts one machine twice gets the arithmetic wrong in the direction that looks
better.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from .compare import SEVERITY_RANK, ReportError, load_report, source_module

# How far behind the newest report in the pile a report has to be before it is
# described as stale. Measured against the pile rather than against the clock,
# so a fleet audited last month reads correctly when you open it this month.
STALE_AFTER_DAYS = 7

DATE_FORMAT = "%Y-%m-%d %H:%M:%S UTC"


def _parse_date(text: str) -> datetime | None:
    try:
        return datetime.strptime(str(text), DATE_FORMAT).replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


@dataclass
class Machine:
    """One report, and the machine it describes."""

    path: str
    hostname: str
    os: str
    audit_date: str
    score: int
    counts: dict
    findings: list[dict] = field(default_factory=list)
    failed_modules: list[str] = field(default_factory=list)
    missing_modules: list[str] = field(default_factory=list)
    stale_days: int = 0

    @property
    def when(self) -> datetime | None:
        return _parse_date(self.audit_date)

    def to_dict(self) -> dict:
        return {
            "path": self.path,
            "hostname": self.hostname,
            "os": self.os,
            "audit_date": self.audit_date,
            "score": self.score,
            "counts": self.counts,
            "failed_modules": self.failed_modules,
            "stale_days": self.stale_days,
        }


def _machine(path: str, report: dict) -> Machine:
    runs = [run for run in (report.get("modules") or []) if isinstance(run, dict)]
    return Machine(
        path=str(path),
        hostname=str(report.get("hostname", "")) or "unknown",
        os=str(report.get("os", "")),
        audit_date=str(report.get("audit_date", "")),
        score=int(report.get("score", 0)),
        counts=dict(report.get("counts") or {}),
        findings=[f for f in (report.get("findings") or []) if isinstance(f, dict)],
        failed_modules=[str(r.get("name", "?")) for r in runs if r.get("failed")],
        missing_modules=[],
    )


@dataclass
class Fleet:
    machines: list[Machine] = field(default_factory=list)
    # Hosts that appeared more than once. Only the newest report of each is kept.
    duplicates: list[str] = field(default_factory=list)
    unreadable: list[str] = field(default_factory=list)

    @property
    def scores(self) -> list[int]:
        return [m.score for m in self.machines]

    @property
    def average_score(self) -> int:
        return round(sum(self.scores) / len(self.scores)) if self.machines else 0

    @property
    def stale(self) -> list[Machine]:
        return [m for m in self.machines if m.stale_days > STALE_AFTER_DAYS]

    @property
    def failed(self) -> list[Machine]:
        """Machines whose score is optimistic by the checks that never ran."""
        return [m for m in self.machines if m.failed_modules]

    def totals(self) -> dict[str, int]:
        levels = ("critical", "high", "medium", "low")
        return {level: sum(m.counts.get(level, 0) for m in self.machines) for level in levels}

    def shared_findings(self) -> list[dict]:
        """What is wrong on more than one machine, worst and most widespread first.

        Keyed the way the diff keys findings, on the id and the title together,
        because one id can say several different things and they are not the
        same problem to fix.
        """
        seen: dict[tuple[str, str], dict] = {}

        for machine in self.machines:
            for finding in machine.findings:
                severity = str(finding.get("severity", ""))
                if severity == "info" or finding.get("accepted"):
                    continue
                key = (str(finding.get("id", "")), str(finding.get("title", "")))
                entry = seen.setdefault(key, {
                    "id": key[0],
                    "title": key[1],
                    "severity": severity,
                    "module": source_module(finding),
                    "machines": [],
                })
                entry["machines"].append(machine.hostname)

        shared = [entry for entry in seen.values() if len(entry["machines"]) > 1]
        shared.sort(key=lambda e: (SEVERITY_RANK.get(e["severity"], 99), -len(e["machines"]), e["id"]))
        return shared

    def only_here(self) -> list[dict]:
        """What is wrong on exactly one machine, which is the other useful list."""
        seen: dict[tuple[str, str], list[str]] = {}
        for machine in self.machines:
            for finding in machine.findings:
                if str(finding.get("severity", "")) == "info" or finding.get("accepted"):
                    continue
                key = (str(finding.get("id", "")), str(finding.get("title", "")))
                seen.setdefault(key, []).append(machine.hostname)

        alone = []
        for machine in self.machines:
            for finding in machine.findings:
                if str(finding.get("severity", "")) == "info" or finding.get("accepted"):
                    continue
                key = (str(finding.get("id", "")), str(finding.get("title", "")))
                if len(seen[key]) == 1:
                    alone.append({
                        "id": key[0],
                        "title": key[1],
                        "severity": str(finding.get("severity", "")),
                        "machine": machine.hostname,
                    })
        alone.sort(key=lambda e: (SEVERITY_RANK.get(e["severity"], 99), e["machine"], e["id"]))
        return alone

    def to_dict(self) -> dict:
        return {
            "machines": [m.to_dict() for m in self.machines],
            "count": len(self.machines),
            "average_score": self.average_score,
            "lowest_score": min(self.scores) if self.scores else 0,
            "totals": self.totals(),
            "shared": self.shared_findings(),
            "only_here": self.only_here(),
            "stale": [m.hostname for m in self.stale],
            "failed": {m.hostname: m.failed_modules for m in self.failed},
            "duplicates": self.duplicates,
            "unreadable": self.unreadable,
        }


def merge_reports(paths: list[str | Path]) -> Fleet:
    """Read every report named, and fold them into one view of the fleet."""
    fleet = Fleet()
    by_host: dict[str, Machine] = {}

    for path in paths:
        try:
            report = load_report(path)
        except ReportError as exc:
            fleet.unreadable.append(str(exc))
            continue

        machine = _machine(path, report)
        existing = by_host.get(machine.hostname)
        if existing is None:
            by_host[machine.hostname] = machine
            continue

        # The same host twice. Keep the newer report and say it happened, since
        # counting one machine twice gets the arithmetic wrong the flattering way.
        fleet.duplicates.append(machine.hostname)
        newer, older = machine, existing
        if (existing.when or datetime.min.replace(tzinfo=timezone.utc)) >= \
                (machine.when or datetime.min.replace(tzinfo=timezone.utc)):
            newer, older = existing, machine
        by_host[machine.hostname] = newer

    fleet.machines = sorted(by_host.values(), key=lambda m: (m.score, m.hostname))
    fleet.duplicates = sorted(set(fleet.duplicates))

    dates = [m.when for m in fleet.machines if m.when]
    if dates:
        newest = max(dates)
        for machine in fleet.machines:
            if machine.when:
                machine.stale_days = max(0, (newest - machine.when).days)

    return fleet
