"""How far behind this machine is on the patches that exist for it."""




from ...host import (
    IS_LINUX,
    IS_MACOS,
    IS_WINDOWS,
    by_platform,
    powershell_json,
    run_command as _run,
    to_int,
)
from ...models import Finding, Severity

def _check_outdated_packages(findings: list[Finding]) -> None:
    if IS_LINUX:
        output = _run(["apt", "list", "--upgradable"], timeout=60)
        if not output:
            _report_unknown_package_state(findings, "apt")
            return
        lines = [l for l in output.splitlines() if "/" in l and "Listing" not in l]
        if lines:
            findings.append(Finding(
                id="SYS-008",
                title="Outdated packages found",
                description=f"{len(lines)} package(s) have available updates.",
                severity=Severity.MEDIUM,
                recommendation="Apply the pending updates, and reboot if the kernel is among them.",
                steps=[
                    'Refresh the package index, then apply the upgrades.',
                    'Look at what is held back: those are usually the ones that matter, waiting on a dependency or a reboot.',
                    'Reboot if the kernel or libc was among them. A patched library does nothing for a process still running the old one.',
                ],
                commands=by_platform(
                    linux=[
                        'sudo apt update && sudo apt upgrade',
                        'apt list --upgradable',
                        "sudo apt install --only-upgrade <package>   # one at a time if you'd rather",
                        "[ -f /var/run/reboot-required ] && echo 'reboot needed'",
                    ],
                ),
                details={"outdated_count": len(lines), "packages": lines[:20]},
                module="system",
            ))
            return

    elif IS_MACOS:
        output = _run(["brew", "outdated"], timeout=60)
        # Nothing outdated and no Homebrew at all both print nothing, so ask.
        if not output and not _run(["brew", "--version"], timeout=20):
            _report_unknown_package_state(findings, "brew")
            return
        lines = [l for l in output.splitlines() if l.strip()]
        if lines:
            findings.append(Finding(
                id="SYS-008",
                title="Outdated packages found",
                description=f"{len(lines)} package(s) have available updates.",
                severity=Severity.MEDIUM,
                recommendation="Upgrade the outdated formulae, then check Software Update for the rest.",
                steps=[
                    'Update the formulae, then upgrade.',
                    'Homebrew is not the whole machine: check Software Update for the parts Apple ships.',
                ],
                commands=by_platform(
                    macos=[
                        'brew update && brew upgrade',
                        'brew outdated',
                        'softwareupdate --list',
                    ],
                ),
                details={"outdated_count": len(lines), "packages": lines[:20]},
                module="system",
            ))
            return

    elif IS_WINDOWS:
        _check_windows_updates(findings)
        return

    else:
        return

    findings.append(Finding(
        id="SYS-009",
        title="All packages up to date",
        description="No outdated packages were detected.",
        severity=Severity.INFO,
        recommendation="Continue keeping packages updated.",
        details={},
        module="system",
    ))


def _report_unknown_package_state(findings: list[Finding], tool: str) -> None:
    # Saying "all up to date" when nothing answered is a lie with a score
    # attached, and it is exactly how an unaudited machine ends up at 100/100.
    findings.append(Finding(
        id="SYS-009",
        title="Package update state unknown",
        description=f"{tool} did not return anything, so installed packages could not be checked for updates.",
        severity=Severity.INFO,
        recommendation="Check for updates with the package manager this system actually uses.",
        details={"tool": tool},
        module="system",
    ))


def _check_windows_updates(findings: list[Finding]) -> None:
    latest = powershell_json(
        "$h = Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 1; "
        "if ($h) { [pscustomobject]@{ Id = $h.HotFixID; "
        "Days = [int](((Get-Date) - $h.InstalledOn).TotalDays) } }",
        timeout=90,
    )

    days = to_int(latest[0].get("Days")) if latest else None
    if days is None:
        findings.append(Finding(
            id="SYS-009",
            title="Update history unavailable",
            description="Could not read the Windows update history, so the patch level is unknown.",
            severity=Severity.INFO,
            recommendation="Check Windows Update manually.",
            details={},
            module="system",
        ))
        return

    kb = str(latest[0].get("Id", ""))
    if days > 60:
        findings.append(Finding(
            id="SYS-008",
            title="Windows updates are behind",
            description=f"The most recent update ({kb}) was installed {days} days ago.",
            severity=Severity.MEDIUM,
            recommendation="Run Windows Update and install the pending security updates.",
            steps=[
                'Install everything Windows Update offers, then reboot.',
                'Check again after the reboot. Some updates only appear once the previous one is in.',
                'Windows Update covers Windows, not the applications on it. Update those too.',
            ],
            commands=by_platform(
                windows=[
                    'Start-Process ms-settings:windowsupdate',
                    'Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 5',
                    'winget upgrade --all',
                ],
            ),
            details={"last_update": kb, "days_since_last_update": days},
            module="system",
        ))
        return

    findings.append(Finding(
        id="SYS-009",
        title="Windows updates are current",
        description=f"The most recent update ({kb}) was installed {days} days ago.",
        severity=Severity.INFO,
        recommendation="Keep Windows Update enabled.",
        details={"last_update": kb, "days_since_last_update": days},
        module="system",
    ))
