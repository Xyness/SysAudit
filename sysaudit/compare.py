"""Comparing one audit against another.

The score is a house scale and it is not calibrated against anything, so the
one thing it is actually good for is comparing a machine to itself after you
have fixed something. That comparison is this file.

Two JSON reports in, one list of what moved out. No state, no history file,
nothing kept between runs: the two reports are the history.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

from .models import SEVERITY_ORDER as _ENUM_ORDER

# The same ordering the rest of the tool uses, keyed by the strings that come
# out of the JSON rather than by the enum.
SEVERITY_RANK = {severity.value: rank for severity, rank in _ENUM_ORDER.items()}

GATE_SEVERITIES = ("critical", "high", "medium", "low")


class ReportError(ValueError):
    """A file that is not a report this tool wrote."""


def load_report(path: str | Path) -> dict:
    """Read a JSON report off disk, with an error a human can act on."""
    path = Path(path)
    try:
        payload = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ReportError(f"{path}: cannot be read ({exc.strerror or exc})") from exc

    try:
        report = json.loads(payload)
    except ValueError as exc:
        raise ReportError(f"{path}: not JSON ({exc})") from exc

    if not isinstance(report, dict) or "findings" not in report:
        raise ReportError(
            f"{path}: not a sysaudit report. Write one with: sysaudit run -f json -o {path}"
        )
    return report


def finding_key(finding: dict) -> tuple[str, str]:
    """What makes two findings, one run apart, the same finding.

    The id on its own is not enough. NET-005 is the firewall check and it has
    five different things it can say, so the same id across two runs can mean
    opposite things. The title separates them and, unlike the description, it
    does not carry a count that moves between runs.
    """
    return (str(finding.get("id", "")), str(finding.get("title", "")))


def source_module(finding: dict) -> str:
    """Which module produced this finding.

    cve files its findings under system, because that is where the packages
    live, so its id is the only thing that says a --no-cve run is why they are
    missing rather than an afternoon of patching.
    """
    if str(finding.get("id", "")).startswith("CVE-"):
        return "cve"
    return str(finding.get("module", ""))


def _module_state(report: dict) -> dict[str, bool]:
    """Every module in this report, and whether it got to the end.

    A module that crashed reported a fraction of what it looks at, so the
    findings it did not produce are missing rather than fixed.
    """
    state: dict[str, bool] = {}
    for run in report.get("modules") or []:
        if isinstance(run, dict) and run.get("name"):
            state[str(run["name"])] = not run.get("failed", False)
    return state


@dataclass
class AuditDiff:
    """What moved between two audits of the same machine."""

    before: dict
    after: dict
    fixed: list[dict] = field(default_factory=list)
    new: list[dict] = field(default_factory=list)
    changed: list[dict] = field(default_factory=list)
    unchanged: list[dict] = field(default_factory=list)
    # Findings from a module that only ran, or only survived, on one side. They
    # are neither fixed nor new: they were not looked for twice.
    uncompared: list[dict] = field(default_factory=list)
    incomparable_modules: list[str] = field(default_factory=list)

    @property
    def score_delta(self) -> int:
        return int(self.after.get("score", 0)) - int(self.before.get("score", 0))

    @property
    def same_machine(self) -> bool:
        """Whether both reports are about the same host.

        Two different machines diff cleanly and mean nothing, which is worth
        saying out loud rather than leaving the reader to notice.
        """
        return str(self.before.get("hostname", "")) == str(self.after.get("hostname", ""))

    def breakdown_delta(self) -> dict[str, int]:
        before = self.before.get("score_breakdown") or {}
        after = self.after.get("score_breakdown") or {}
        return {
            module: int(after[module]) - int(before.get(module, 100))
            for module in after
            if module in before
        }

    def new_at_or_above(self, severity: str) -> list[dict]:
        """New findings at least as serious as this level, worst first."""
        ceiling = SEVERITY_RANK.get(severity, len(SEVERITY_RANK))
        return [
            f for f in self.new
            if SEVERITY_RANK.get(str(f.get("severity", "")), 99) <= ceiling
        ]

    def to_dict(self) -> dict:
        return {
            "before": _summary(self.before),
            "after": _summary(self.after),
            "same_machine": self.same_machine,
            "score_delta": self.score_delta,
            "breakdown_delta": self.breakdown_delta(),
            "counts": {
                "fixed": len(self.fixed),
                "new": len(self.new),
                "changed": len(self.changed),
                "unchanged": len(self.unchanged),
                "uncompared": len(self.uncompared),
            },
            "incomparable_modules": self.incomparable_modules,
            "fixed": self.fixed,
            "new": self.new,
            "changed": self.changed,
            "unchanged": self.unchanged,
            "uncompared": self.uncompared,
        }


def _summary(report: dict) -> dict:
    return {
        "hostname": report.get("hostname", ""),
        "os": report.get("os", ""),
        "audit_date": report.get("audit_date", ""),
        "score": report.get("score", 0),
        "counts": report.get("counts", {}),
    }


def _sort(findings: list[dict]) -> list[dict]:
    return sorted(findings, key=lambda f: (
        SEVERITY_RANK.get(str(f.get("severity", "")), 99),
        str(f.get("id", "")),
    ))


def compare_reports(before: dict, after: dict) -> AuditDiff:
    """Work out what the second audit says that the first one did not."""
    before_state = _module_state(before)
    after_state = _module_state(after)

    if before_state and after_state:
        comparable = {
            name for name in set(before_state) & set(after_state)
            if before_state[name] and after_state[name]
        }
        incomparable = sorted((set(before_state) | set(after_state)) - comparable)
    else:
        # A report without a module list predates that field. Comparing all of
        # it is the only option, and it is better than comparing none of it.
        comparable = None
        incomparable = []

    def comparable_finding(finding: dict) -> bool:
        return comparable is None or source_module(finding) in comparable

    before_findings = {finding_key(f): f for f in before.get("findings") or []}
    after_findings = {finding_key(f): f for f in after.get("findings") or []}

    diff = AuditDiff(before=before, after=after, incomparable_modules=incomparable)

    for key, finding in after_findings.items():
        if not comparable_finding(finding):
            diff.uncompared.append(dict(finding, state="not compared"))
        elif key not in before_findings:
            diff.new.append(finding)
        else:
            was = before_findings[key]
            # Accepting a finding is a change worth seeing: the report reads
            # the same either side of it and the score does not.
            if (was.get("description") != finding.get("description")
                    or was.get("severity") != finding.get("severity")
                    or bool(was.get("accepted")) != bool(finding.get("accepted"))):
                diff.changed.append({
                    **finding,
                    "was_description": was.get("description", ""),
                    "was_severity": was.get("severity", ""),
                    "was_accepted": bool(was.get("accepted")),
                })
            else:
                diff.unchanged.append(finding)

    for key, finding in before_findings.items():
        if key in after_findings:
            continue
        if comparable_finding(finding):
            diff.fixed.append(finding)
        else:
            diff.uncompared.append(dict(finding, state="no longer looked for"))

    diff.fixed = _sort(diff.fixed)
    diff.new = _sort(diff.new)
    diff.changed = _sort(diff.changed)
    diff.unchanged = _sort(diff.unchanged)
    diff.uncompared = _sort(diff.uncompared)
    return diff
