"""Regenerate docs/demo.svg, the terminal capture in the README.

The report is fabricated rather than captured from a real run. A real capture
would publish one machine's actual posture in a README, and the findings here
are the ones the modules really emit, with the ids they really carry, so the
picture is honest about what the tool prints without being honest about
somebody's laptop.

    python3 scripts/demo.py
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from rich.console import Console  # noqa: E402
from rich.text import Text  # noqa: E402

from sysaudit import render  # noqa: E402
from sysaudit.models import AuditReport, Finding, ModuleRun, Severity  # noqa: E402
from sysaudit.scoring import calculate_scores  # noqa: E402

HOSTNAME = "workstation"
OS_NAME = "Linux-6.8.0-45-generic-x86_64-with-glibc2.39"

FINDINGS = [
    ("NET-002", "network", Severity.HIGH, "Ports exposed on all interfaces",
     "3 service(s) are listening on every interface rather than on localhost.",
     "Bind them to 127.0.0.1, or put a firewall rule in front of them."),
    ("FILE-002", "files", Severity.HIGH, "World-writable files in sensitive directories",
     "7 file(s) under system directories can be written by any user.",
     "Take the world-writable bit off, and check who owns them."),
    ("SYS-007", "system", Severity.MEDIUM, "Non-standard SUID binaries found",
     "Found 2 SUID binary(ies) outside the known whitelist.",
     "Find out which of these a package owns, and take the SUID bit off the rest."),
    ("SYS-008", "system", Severity.MEDIUM, "Outdated packages found",
     "31 package(s) have an update waiting.",
     "Apply the updates, then restart what was using the old libraries."),
    ("AUTH-010", "auth", Severity.MEDIUM, "NOPASSWD sudo rules detected",
     "1 sudo rule grants root without asking for a password.",
     "Drop NOPASSWD unless a script genuinely needs it unattended."),
    ("SEC-001", "secrets", Severity.MEDIUM, "SSH private keys with no passphrase",
     "1 private key(s) are stored unencrypted, so the file is the whole secret. Anyone who ends "
     "up with a copy can use it, with nothing else to get past.",
     "Add a passphrase. It takes one command and does not change the key."),
    ("HARD-003", "hardening", Severity.MEDIUM, "Nothing confines a service that gets broken into",
     "AppArmor is loaded with no profile enforcing. Without one of them, a compromised service "
     "can reach everything the account it runs as can reach.",
     "Turn on whichever one your distribution ships and leave it enforcing."),
    ("AUTH-005", "auth", Severity.LOW, "SSH authorized keys found",
     "2 account(s) accept an SSH key.",
     "Confirm every key still belongs to somebody who should have it."),
    ("CONT-002", "containers", Severity.HIGH, "Accounts that are root by way of the container group",
     "2 account(s) are in a group that can drive the container daemon. Each of them can become "
     "root on this machine with one command, without a password and without leaving a sudo entry "
     "behind.",
     "Treat this list as the list of administrators, or take people off it."),
    ("HARD-002", "hardening", Severity.LOW, "Kernel hardening settings that are switched off",
     "3 kernel setting(s) are not at the value that limits what a program on this machine can "
     "reach.",
     "Read what each one gives away below, then set the ones that apply to this machine."),
    ("CVE-006", "system", Severity.LOW, "Low severity CVEs found",
     "4 low severity vulnerability(ies) detected.",
     "Review and update affected packages during next maintenance window."),
    ("SYS-001", "system", Severity.INFO, "System information", "", ""),
    ("SYS-004", "system", Severity.INFO, "Running services inventory", "", ""),
    ("SYS-006", "system", Severity.INFO, "Cron jobs inventory", "", ""),
    ("NET-004", "network", Severity.INFO, "Listening ports inventory", "", ""),
    ("NET-005", "network", Severity.INFO, "Firewall (UFW) is active", "", ""),
    ("NET-008", "network", Severity.INFO, "Network interfaces inventory", "", ""),
    ("AUTH-007", "auth", Severity.INFO, "Recent login activity", "", ""),
    ("AUTH-008", "auth", Severity.INFO, "Cannot read authentication logs", "", ""),
    ("SYS-016", "system", Severity.INFO, "Autostart inventory", "", ""),
    ("SEC-004", "secrets", Severity.INFO, "Credential files on this machine", "", ""),
    ("CONT-005", "containers", Severity.INFO, "Running containers inventory", "", ""),
]

# name, seconds, how many findings that module produced
RUNS = [
    ("system", 2.1, 6),
    ("network", 0.8, 4),
    ("auth", 1.2, 4),
    ("files", 3.4, 1),
    ("hardening", 0.1, 2),
    ("secrets", 0.9, 2),
    ("containers", 0.4, 2),
    ("cve", 4.7, 1),
]


def build_report() -> AuditReport:
    report = AuditReport(
        hostname=HOSTNAME,
        os=OS_NAME,
        audit_date="2026-08-26 00:14:31 UTC",
        duration_seconds=5.1,
        findings=[
            Finding(id=fid, title=title, description=description, severity=severity,
                    recommendation=fix, module=module)
            for fid, module, severity, title, description, fix in FINDINGS
        ],
        modules=[ModuleRun(name=name, duration_seconds=seconds, finding_count=count)
                 for name, seconds, count in RUNS],
    )
    calculate_scores(report)
    return report


def main() -> None:
    report = build_report()
    console = Console(record=True, width=92, force_terminal=True, highlight=False)

    render.wordmark(console)
    console.print(Text("$ sudo sysaudit run", style="white"))
    console.print()

    progress = render.PlainProgress(console)
    progress.audit_started(report.hostname, report.os)
    for run in report.modules:
        progress.module_started(run.name)
    for run in report.modules:
        progress.module_finished(run)
    progress.audit_finished(report)

    render.report_view(console, report, output="sysaudit_report_2026-08-26.html")

    destination = Path(__file__).resolve().parent.parent / "docs" / "demo.svg"
    console.save_svg(str(destination), title="sysaudit run")
    print(f"\nwrote {destination}")


if __name__ == "__main__":
    main()
