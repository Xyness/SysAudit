"""Turning a report into a pass or a fail, for a pipeline.

The gate is deliberately separate from the audit. The report is written either
way and says the same thing either way; all this decides is the exit code, so
a build that fails still has the file explaining why.
"""

from __future__ import annotations

from .compare import GATE_SEVERITIES, SEVERITY_RANK

# 0 wrote a report, 1 a module name that does not exist, 2 a flag that does not,
# 3 a report that was written and did not pass the gate.
EXIT_GATE_FAILED = 3


def normalise_severity(value: str) -> str | None:
    """A --fail-on value, or None if it is not one of the four."""
    lowered = str(value).strip().lower()
    return lowered if lowered in GATE_SEVERITIES else None


def _at_or_above(findings: list[dict], severity: str) -> list[dict]:
    ceiling = SEVERITY_RANK.get(severity, len(SEVERITY_RANK))
    return [
        f for f in findings
        # An accepted finding does not fail a build, which is the entire point
        # of having somewhere to accept one.
        if not f.get("accepted")
        and SEVERITY_RANK.get(str(f.get("severity", "")), 99) <= ceiling
    ]


def gate_failures(
    report: dict,
    fail_on: str | None = None,
    min_score: int | None = None,
    strict: bool = False,
) -> list[str]:
    """Why this run should fail the build. An empty list is a pass."""
    reasons: list[str] = []
    findings = report.get("findings") or []

    if fail_on:
        matching = _at_or_above(findings, fail_on)
        if matching:
            # The count and the threshold, and nothing assembled out of pieces.
            # These lines go through the catalogue on the way to the terminal,
            # and a tally built here would arrive as a shape nothing matches.
            reasons.append(f"{len(matching)} finding(s) at {fail_on} or worse")

    if min_score is not None:
        score = int(report.get("score", 0))
        if score < min_score:
            reasons.append(f"score {score} is below the {min_score} required")

    if strict:
        # A module that stopped early did not report what it never looked at,
        # so the score above it is optimistic by exactly those checks. Passing
        # on that number is the failure mode worth catching.
        crashed = [
            str(run.get("name", "?"))
            for run in report.get("modules") or []
            if isinstance(run, dict) and run.get("failed")
        ]
        if crashed:
            reasons.append(
                f"module(s) did not finish, so the score is optimistic: {', '.join(crashed)}"
            )

    return reasons


def diff_gate_failures(diff, fail_on: str | None = None) -> list[str]:
    """Why a comparison should fail the build: what got worse, not what is wrong."""
    reasons: list[str] = []

    if fail_on:
        regressions = diff.new_at_or_above(fail_on)
        if regressions:
            reasons.append(
                f"{len(regressions)} new finding(s) at {fail_on} or worse since the last audit"
            )

    # A module missing from one side is worth saying out loud, and the
    # comparison says so, but it is not on its own a reason to fail a build:
    # --no-cve on one run and not the other is the ordinary way to get here.
    return reasons
