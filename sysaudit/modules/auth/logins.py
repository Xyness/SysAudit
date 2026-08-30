"""Who has logged in, and how many people have failed to."""


from pathlib import Path

from ... import config
from ...host import (
    IS_WINDOWS,
    by_platform,
    elevation_hint,
    is_admin,
    powershell_json,
    run_command as _run,
    to_int,
)
from ...models import Finding, Severity

BRUTE_FORCE_ADVICE = (
    "Set an account lockout threshold and restrict who can reach RDP and SMB from outside."
    if IS_WINDOWS
    else "Install fail2ban, review source IPs, and consider changing SSH port."
)


FAILED_LOGON_EVENT = 4625


FAILED_LOGON_WINDOW_DAYS = 7


def _check_last_logins(findings: list[Finding]) -> None:
    if IS_WINDOWS:
        return

    output = _run(["last", "-n", "20"])
    if not output:
        return

    lines = [l for l in output.splitlines() if l.strip() and "wtmp" not in l.lower() and "reboot" not in l.lower()]
    findings.append(Finding(
        id="AUTH-007",
        title="Recent login activity",
        description=f"Last {min(len(lines), 20)} login sessions recorded.",
        severity=Severity.INFO,
        recommendation="Monitor login activity for unauthorized access.",
        commands=by_platform(
            linux=[
                'last -n 30',
                'who',
            ],
        ),
        details={"recent_logins": lines[:10]},
        module="auth",
    ))


def _windows_failed_logon_count() -> int | None:
    """Failed logons in the last week, or None when the log wasn't readable."""
    rows = powershell_json(
        "Get-WinEvent -FilterHashtable @{LogName='Security'; "
        f"Id={FAILED_LOGON_EVENT}; StartTime=(Get-Date).AddDays(-{FAILED_LOGON_WINDOW_DAYS})}} "
        "-MaxEvents 500 | Measure-Object | Select-Object Count",
        timeout=120,
    )
    if not rows:
        return None
    return to_int(rows[0].get("Count"))


def _check_failed_logins(findings: list[Finding]) -> None:
    if IS_WINDOWS:
        failed_count = _windows_failed_logon_count()
        # Reading the security log takes administrator rights, and a denied read
        # counts zero events rather than saying no.
        if failed_count is None or (failed_count == 0 and not is_admin()):
            findings.append(Finding(
                id="AUTH-008",
                title="Cannot read authentication logs",
                description="The Windows security event log could not be read, so failed logons were not counted.",
                severity=Severity.INFO,
                recommendation=elevation_hint(),
                steps=[
                    'Reading the security event log needs administrator rights, so failed logons were not counted rather than counted as zero.',
                    'Re-run from an elevated PowerShell.',
                ],
                commands=by_platform(
                    windows=[
                        "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} -MaxEvents 20 | Select-Object TimeCreated, Message",
                    ],
                ),
                details={},
                module="auth",
            ))
            return
    else:
        failed_count = 0
        output = _run(["lastb", "-n", "100"])
        if output:
            lines = [l for l in output.splitlines() if l.strip() and "btmp" not in l.lower()]
            failed_count = len(lines)
        else:
            auth_log = Path("/var/log/auth.log")
            if auth_log.exists():
                try:
                    content = auth_log.read_text(errors="replace")
                    failed_count = content.lower().count("failed password")
                except PermissionError:
                    findings.append(Finding(
                        id="AUTH-008",
                        title="Cannot read authentication logs",
                        description="Insufficient permissions to read /var/log/auth.log or lastb.",
                        severity=Severity.INFO,
                        recommendation="Run SysAudit with sudo to check failed login attempts.",
                        steps=[
                            'The authentication log is root-only, so failed logins were not counted rather than counted as zero.',
                        ],
                        commands=[
                            'sudo sysaudit run',
                        ],
                        details={},
                        module="auth",
                    ))
                    return

    threshold = config.active().failed_login_threshold
    if failed_count > threshold:
        findings.append(Finding(
            id="AUTH-009",
            title="High number of failed login attempts",
            description=f"{failed_count} failed login attempts detected. Possible brute-force attack.",
            severity=Severity.HIGH,
            recommendation=BRUTE_FORCE_ADVICE,
            steps=by_platform(
                linux=[
                    'Look at where they came from. A handful of addresses trying thousands of times is the internet; one address trying five times is somebody who forgot a password.',
                    'Check none of them succeeded, which is the question that actually matters.',
                    'Put something in front of SSH that rate-limits: fail2ban is two commands away. Better still, turn off password authentication entirely and use keys.',
                ],
                windows=[
                    'Look at where they came from. The 4625 events carry the source address and the account that was tried.',
                    'Set an account lockout threshold, so guessing stops being free.',
                    'If they are arriving over RDP or SMB from outside, restrict those at the firewall rather than hoping the lockout holds.',
                ],
            ),
            commands=by_platform(
                linux=[
                    'sudo lastb | head -30',
                    "sudo grep 'Failed password' /var/log/auth.log | awk '{print $(NF-3)}' | sort | uniq -c | sort -rn | head",
                    "sudo grep 'Accepted' /var/log/auth.log | tail   # did any of them get in",
                    'sudo apt install fail2ban && sudo systemctl enable --now fail2ban',
                ],
                windows=[
                    "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} -MaxEvents 50 | Select-Object TimeCreated, @{n='Account';e={$_.Properties[5].Value}}, @{n='Source';e={$_.Properties[19].Value}}",
                    'net accounts /lockoutthreshold:10 /lockoutduration:15',
                    "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4624} -MaxEvents 20 | Select-Object TimeCreated",
                ],
            ),
            details={"failed_count": failed_count},
            references=["ATT&CK T1110 Brute Force"],
            module="auth",
        ))
    elif failed_count > threshold // 5:
        findings.append(Finding(
            id="AUTH-009",
            title="Failed login attempts detected",
            description=f"{failed_count} failed login attempts detected.",
            severity=Severity.MEDIUM,
            recommendation="Monitor failed login attempts. " + BRUTE_FORCE_ADVICE,
            steps=[
                'At this volume it is more likely a wrong password than an attack, but check where the attempts came from before deciding that.',
                'If they came from outside the network, treat the count as a floor rather than a total: log rotation hides the rest.',
            ],
            commands=by_platform(
                linux=[
                    'sudo lastb | head -20',
                ],
                windows=[
                    "Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625} -MaxEvents 20 | Select-Object TimeCreated, Message",
                ],
            ),
            details={"failed_count": failed_count},
            references=["ATT&CK T1110 Brute Force"],
            module="auth",
        ))
