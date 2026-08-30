"""Runs the audit modules and assembles the report."""

from __future__ import annotations

import asyncio
import platform
import time
from datetime import datetime, timezone

from .config import Config, active as active_config
from .host import IS_SUPPORTED, hostname
from .models import AuditReport, Finding, ModuleRun, Severity
from .modules import auth, containers, files, hardening, network, secrets, system
from .modules import cve as cve_module
from .scoring import calculate_scores

ALL_MODULES = {
    "system": system,
    "network": network,
    "auth": auth,
    "files": files,
    "hardening": hardening,
    "secrets": secrets,
    "containers": containers,
}

# cve is not in ALL_MODULES because --modules selects from the four that read
# the machine, and cve is turned off with its own flag. The catalogue lists it
# anyway, since from the outside it is a module like the others.
CATALOGUE = {**ALL_MODULES, "cve": cve_module}


async def run_audit(
    modules: list[str] | None = None,
    skip_cve: bool = False,
    on_module_start: callable = None,
    on_module_done: callable = None,
    config: Config | None = None,
) -> AuditReport:
    config = config or active_config()
    selected = modules or list(ALL_MODULES.keys())
    findings: list[Finding] = []
    runs: list[ModuleRun] = []
    start = time.monotonic()

    tasks = []
    for name in selected:
        if name in ALL_MODULES:
            tasks.append(_run_module(name, ALL_MODULES[name], findings, runs, on_module_start, on_module_done))

    if not skip_cve:
        tasks.append(_run_module("cve", cve_module, findings, runs, on_module_start, on_module_done))

    await asyncio.gather(*tasks)

    # The modules finish out of order because they run concurrently. Ordering the
    # rows by the order they were asked for keeps the table stable between runs.
    order = [name for name in selected if name in ALL_MODULES] + ([] if skip_cve else ["cve"])
    runs.sort(key=lambda run: order.index(run.name) if run.name in order else len(order))

    if not IS_SUPPORTED:
        # Every check would come back empty and the score would come out at 100,
        # which reads as a clean machine rather than an unexamined one.
        findings.append(Finding(
            id="SYS-000",
            title="Unsupported platform",
            description=(
                f"SysAudit audits Linux, macOS and Windows. On {platform.system() or 'this system'} "
                "almost every check has nothing to look at, so the score below means nothing."
            ),
            severity=Severity.INFO,
            recommendation="Read this report as unknown rather than as good news.",
            steps=[
                "The checks are written for Linux, macOS and Windows. On anything else they find "
                "nothing, which is not the same as there being nothing to find.",
            ],
            details={"platform": platform.system()},
            module="system",
        ))

    # After every module and before the score, because relevelling a finding
    # and accepting one both change the number the report opens with.
    apply_config(findings, config)

    duration = time.monotonic() - start

    report = AuditReport(
        hostname=hostname(),
        os=platform.platform(),
        audit_date=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        duration_seconds=round(duration, 1),
        findings=findings,
        modules=runs,
    )

    calculate_scores(report)
    return report


def apply_config(findings: list[Finding], config: Config) -> None:
    """Relevel and accept what the config file asked for, and say what ran out.

    Both of the notes this adds are informational and neither changes a score.
    They are here because a baseline that quietly stops applying, or one nobody
    has revisited since the machine was built, is the way this mechanism fails.
    """
    accepted: list[dict] = []
    expired: list[dict] = []

    for finding in findings:
        override = config.severity.get(finding.id)
        if override:
            finding.severity = Severity(override)

        entry = config.acceptance_for(finding)
        if entry is None:
            continue

        if entry.expired():
            # Not accepted: the finding is back and counting, which is what an
            # expiry is for. All that is left to do is say why it reappeared.
            expired.append({**entry.to_dict(), "finding": finding.title})
            continue

        finding.accepted = True
        finding.accepted_reason = entry.reason
        finding.accepted_until = entry.expires.isoformat() if entry.expires else "never"
        accepted.append({**entry.to_dict(), "finding": finding.title})

    if accepted:
        unexplained = sum(1 for entry in accepted if not entry["reason"])
        findings.append(Finding(
            id="CONF-001",
            title="Findings accepted by the config file",
            description=(
                f"{len(accepted)} finding(s) are accepted and do not count towards the score. "
                + (f"{unexplained} of them carry no reason. " if unexplained else "")
                + "They are still in this report, below."
            ),
            severity=Severity.INFO,
            recommendation="Read them anyway. An accepted finding is a decision, and decisions go stale.",
            steps=[
                'The score above is the score of everything else. These are excluded from it by a file, not by anything that happened on the machine.',
                'Each one carries the reason it was accepted and the date the acceptance runs out. When it does, the finding comes back on its own and starts counting again.',
                'A reason that is empty is an acceptance nobody will be able to defend in six months, including the person who wrote it.',
            ],
            details={"accepted": accepted, "config": str(config.path or "")},
            module="system",
        ))

    if expired:
        findings.append(Finding(
            id="CONF-002",
            title="Accepted findings whose acceptance has run out",
            description=(
                f"{len(expired)} acceptance(s) have passed their expiry date. Those findings are "
                "back in the report and back in the score."
            ),
            severity=Severity.INFO,
            recommendation="Decide again: fix it, or write a new date and a reason that is still true.",
            steps=[
                'This is not a new problem on the machine. It is an old decision that was given an end date, and the date has passed.',
                'If the reason still holds, extend the entry in the config file. If it does not, the finding is above and it needs fixing.',
                'An acceptance with no expiry never gets here, which is why one is written by default.',
            ],
            details={"expired": expired, "config": str(config.path or "")},
            module="system",
        ))


async def _run_module(
    name: str,
    module,
    findings: list[Finding],
    runs: list[ModuleRun],
    on_start: callable = None,
    on_done: callable = None,
) -> None:
    if on_start:
        on_start(name)

    module_findings: list[Finding] = []
    error = ""
    start = time.monotonic()

    try:
        await module.run(module_findings)
    except Exception as e:
        error = str(e)
        # One module blowing up shouldn't cost you the whole report, so the failure
        # becomes a finding of its own and the rest carries on.
        module_findings.append(Finding(
            id=f"{name.upper()}-ERR",
            title=f"Error in {name} module",
            description=f"Module '{name}' encountered an error: {e}",
            severity=Severity.INFO,
            recommendation="Check permissions and try running with sudo.",
            steps=[
                "This module stopped early, so its part of the report is incomplete and the score "
                "it contributed is optimistic.",
                "Re-run elevated. Most of these are a permission the check did not have.",
                "If it happens again with privileges, the error below is worth an issue on the repository.",
            ],
            details={"error": str(e)},
            module=name if name != "cve" else "system",
        ))

    elapsed = time.monotonic() - start
    findings.extend(module_findings)

    run = ModuleRun(
        name=name,
        duration_seconds=round(elapsed, 1),
        finding_count=len(module_findings),
        failed=bool(error),
        error=error,
    )
    runs.append(run)

    if on_done:
        on_done(run)
