"""Cron and the task scheduler: the two places people look."""


from pathlib import Path


from ...host import IS_WINDOWS, by_platform, powershell_json, run_command as _run
from ...models import Finding, Severity

SUSPICIOUS_CRON_COMMANDS = (
    "curl", "wget", "nc ", "ncat", "bash -i", "/dev/tcp", "base64",
)


# Every one of these ships with Windows, and every one of them shows up in a
# scheduled task far more often in malware than in ordinary software. Bare curl
# and wget are deliberately not in the list: curl.exe is part of Windows now and
# flagging it would cost more in false alarms than it's worth.
SUSPICIOUS_TASK_COMMANDS = (
    "-enc ", "-encodedcommand", "-w hidden", "-windowstyle hidden",
    "frombase64string", "downloadstring", "downloadfile", "invoke-expression",
    "iex ", "invoke-webrequest", "certutil", "bitsadmin", "mshta", "regsvr32",
)


def _suspicious_entries(entries: list[str], keywords: tuple[str, ...]) -> list[str]:
    """The scheduled jobs whose command line contains something worth reading twice."""
    suspicious = []
    for entry in entries:
        entry_lower = entry.lower()
        for keyword in keywords:
            if keyword in entry_lower:
                suspicious.append(entry)
                break
    return suspicious


def _check_crontabs(findings: list[Finding]) -> None:
    if IS_WINDOWS:
        return

    cron_entries: list[str] = []

    cron_dirs = ["/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly",
                 "/etc/cron.weekly", "/etc/cron.monthly"]
    for d in cron_dirs:
        p = Path(d)
        if p.is_dir():
            for f in p.iterdir():
                if f.is_file():
                    try:
                        content = f.read_text(errors="replace")
                        for line in content.splitlines():
                            stripped = line.strip()
                            if stripped and not stripped.startswith("#"):
                                cron_entries.append(f"{f}: {stripped}")
                    except PermissionError:
                        pass

    crontab_output = _run(["crontab", "-l"])
    if crontab_output:
        for line in crontab_output.splitlines():
            stripped = line.strip()
            if stripped and not stripped.startswith("#"):
                cron_entries.append(f"user crontab: {stripped}")

    suspicious = _suspicious_entries(cron_entries, SUSPICIOUS_CRON_COMMANDS)
    if suspicious:
        findings.append(Finding(
            id="SYS-005",
            title="Suspicious cron entries detected",
            description=f"Found {len(suspicious)} cron entry(ies) with suspicious commands.",
            severity=Severity.HIGH,
            recommendation="Review and remove unauthorized cron jobs.",
            steps=[
                'Open the file named in the evidence below and read the whole line, not just the part that matched.',
                'If you did not write it, remove it.',
                'Check the other cron locations as well. A planted entry usually has a twin somewhere that puts it back.',
            ],
            commands=by_platform(
                linux=[
                    'sudo crontab -l -u <user>',
                    'sudo crontab -e -u <user>',
                    'ls -la /etc/cron.d/ /etc/cron.daily/ /var/spool/cron/crontabs/',
                    'sudo systemctl list-timers --all',
                ],
            ),
            details={"suspicious_entries": suspicious},
            references=["ATT&CK T1053 Scheduled Task/Job"],
            module="system",
        ))

    if cron_entries:
        findings.append(Finding(
            id="SYS-006",
            title="Cron jobs inventory",
            description=f"{len(cron_entries)} cron entries found across system and user crontabs.",
            severity=Severity.INFO,
            recommendation="Regularly audit cron jobs for unauthorized tasks.",
            commands=by_platform(
                linux=[
                    "crontab -l",
                    "sudo ls -la /etc/cron.d/ /etc/cron.daily/",
                    "systemctl list-timers --all",
                ],
            ),
            details={"count": len(cron_entries)},
            references=["ATT&CK T1053 Scheduled Task/Job"],
            module="system",
        ))


def _check_scheduled_tasks(findings: list[Finding]) -> None:
    if not IS_WINDOWS:
        return

    tasks = powershell_json(
        "Get-ScheduledTask | Where-Object { $_.State -ne 'Disabled' } | ForEach-Object { "
        "[pscustomobject]@{ "
        "Name = $_.TaskPath + $_.TaskName; "
        "Author = $_.Author; "
        "Action = (($_.Actions | ForEach-Object { $_.Execute + ' ' + $_.Arguments }) -join ' | ') "
        "} }",
        timeout=90,
        depth=2,
    )

    entries = [
        f"{task.get('Name', '')}: {str(task.get('Action', '')).strip()}"
        for task in tasks
        if task.get("Name")
    ]

    suspicious = _suspicious_entries(entries, SUSPICIOUS_TASK_COMMANDS)
    if suspicious:
        findings.append(Finding(
            id="SYS-005",
            title="Suspicious scheduled tasks detected",
            description=f"Found {len(suspicious)} scheduled task(s) running commands worth a second look.",
            severity=Severity.HIGH,
            recommendation="Review each task in Task Scheduler and remove the ones you did not create.",
            steps=[
                "Look at the task's actions in full. The command line in the evidence is what it runs at every trigger.",
                "Check who registered it and when. A task with no author, or one created around a date you don't recognise, is worth pulling on.",
                'Delete the ones you did not create, then look for a second task or service that would recreate them.',
            ],
            commands=by_platform(
                windows=[
                    "Get-ScheduledTask -TaskName '<name>' | Select-Object -ExpandProperty Actions",
                    "Get-ScheduledTaskInfo -TaskName '<name>'",
                    "Unregister-ScheduledTask -TaskName '<name>' -Confirm:$false",
                ],
            ),
            details={"suspicious_entries": suspicious[:30]},
            references=["ATT&CK T1053 Scheduled Task/Job"],
            module="system",
        ))

    if entries:
        findings.append(Finding(
            id="SYS-006",
            title="Scheduled tasks inventory",
            description=f"{len(entries)} enabled scheduled task(s) registered on this machine.",
            severity=Severity.INFO,
            recommendation="Regularly audit scheduled tasks for unauthorized entries.",
            commands=by_platform(
                windows=[
                    "Get-ScheduledTask | Where-Object State -ne 'Disabled' | Select-Object TaskPath, TaskName",
                ],
            ),
            details={"count": len(entries)},
            references=["ATT&CK T1053 Scheduled Task/Job"],
            module="system",
        ))
