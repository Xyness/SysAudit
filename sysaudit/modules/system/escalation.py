"""The ways an ordinary account on this machine becomes an administrative one."""


from pathlib import Path


from ...host import (
    IS_LINUX,
    IS_WINDOWS,
    by_platform,
    registry_value,
    run_command_status as _run_status,
    to_int,
)
from ...models import Finding, Severity
from .inventory import _windows_services

KNOWN_SUID = {
    "su", "sudo", "passwd", "ping", "mount", "umount", "chsh", "chfn",
    "newgrp", "gpasswd", "pkexec", "fusermount", "fusermount3",
    "unix_chkpwd", "at", "crontab", "ssh-agent", "wall", "write",
    "expiry", "sg", "chage", "staprun", "mount.nfs", "umount.nfs",
}


UAC_POLICY_KEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"


INSTALLER_POLICY_KEY = r"SOFTWARE\Policies\Microsoft\Windows\Installer"


def _check_suid(findings: list[Finding]) -> None:
    if not IS_LINUX:
        return

    output, finished = _run_status(
        ["find", "/usr", "/bin", "/sbin", "-perm", "-4000", "-type", "f"], timeout=60,
    )
    if not finished:
        # A search that was killed at its timeout found nothing, and so did a
        # search that ran to the end on a machine with nothing to find. Only
        # one of those is a pass.
        findings.append(Finding(
            id="SYS-020",
            title="The search for setuid binaries did not finish",
            description=(
                "The walk over /usr, /bin and /sbin was stopped at its timeout, so this machine's "
                "setuid binaries were not checked. Treat that as unknown rather than as clean."
            ),
            severity=Severity.INFO,
            recommendation="Run the search by hand, where it can take as long as it needs.",
            steps=[
                'The timeout is there so one slow filesystem cannot hold up the whole audit. A network mount or a filesystem with a great many small files is the usual reason it is reached.',
                'The command below is the same search without a clock on it.',
                'Anything it prints that is not a binary your distribution ships is the part worth reading.',
            ],
            commands=by_platform(
                linux=['sudo find /usr /bin /sbin -perm -4000 -type f'],
            ),
            details={"searched": ["/usr", "/bin", "/sbin"]},
            module="system",
        ))
        return

    if not output:
        return

    suid_files = [line.strip() for line in output.splitlines() if line.strip()]
    unknown = []
    for f in suid_files:
        name = Path(f).name
        if name not in KNOWN_SUID:
            unknown.append(f)

    if unknown:
        findings.append(Finding(
            id="SYS-007",
            title="Non-standard SUID binaries found",
            description=f"Found {len(unknown)} SUID binary(ies) outside the known whitelist.",
            severity=Severity.MEDIUM,
            recommendation="Find out which of these a package owns, and take the SUID bit off the rest.",
            steps=[
                'For each binary, ask the package manager whether it owns it. A SUID binary that came from a package is usually meant to be there.',
                'For anything unowned, or owned by something you did not install on purpose, remove the SUID bit and see whether anything breaks.',
                'A SUID binary in /tmp, /home or /var is not a packaging quirk. Treat it as a backdoor and look at when it appeared.',
            ],
            commands=by_platform(
                linux=[
                    'dpkg -S <path>   # or: rpm -qf <path>',
                    'sudo chmod u-s <path>',
                    "sudo find / -perm -4000 -type f -newermt '30 days ago' -ls 2>/dev/null",
                ],
            ),
            details={"unknown_suid": unknown},
            references=["ATT&CK T1548.001 Setuid and Setgid"],
            module="system",
        ))


def is_unquoted_service_path(path: str) -> bool:
    """Whether a service command line can be hijacked by a file planted earlier in it.

    Windows splits an unquoted path on spaces, so a service registered as
    C:\\Program Files\\App\\svc.exe has Windows try C:\\Program.exe first. Anyone
    who can write to C:\\ then owns a service that usually runs as SYSTEM.
    """
    path = path.strip()
    if not path or path.startswith('"'):
        return False

    lowered = path.lower()
    if ".exe" not in lowered:
        return False

    executable = lowered.split(".exe", 1)[0]
    return " " in executable


def _check_service_paths(findings: list[Finding]) -> None:
    if not IS_WINDOWS:
        return

    vulnerable = [
        {"service": svc.get("Name", ""), "path": svc.get("PathName", ""), "runs_as": svc.get("StartName", "")}
        for svc in _windows_services()
        if is_unquoted_service_path(str(svc.get("PathName", "")))
    ]

    if vulnerable:
        example_service = vulnerable[0]["service"]
        findings.append(Finding(
            id="SYS-010",
            title="Services registered with an unquoted path",
            description=f"{len(vulnerable)} service(s) have a space in an unquoted executable path.",
            severity=Severity.MEDIUM,
            recommendation="Quote the ImagePath of each service, or move the binary somewhere without spaces.",
            steps=[
                'Confirm the path in the evidence really does contain a space and no quotes.',
                'Quote it. Note the space after binPath= in the command below: sc.exe requires it and fails oddly without it.',
                'Restart the service and check it still starts.',
            ],
            commands=by_platform(
                windows=[
                    f'sc.exe qc "{example_service}"',
                    'sc.exe config "<service>" binPath= "\\"C:\\Program Files\\Vendor\\agent.exe\\""',
                    "Restart-Service -Name '<service>'",
                ],
            ),
            details={"services": vulnerable[:20]},
            references=["ATT&CK T1574.009 Path Interception by Unquoted Path"],
            module="system",
        ))


def _check_uac(findings: list[Finding]) -> None:
    if not IS_WINDOWS:
        return

    enable_lua = to_int(registry_value("HKLM", UAC_POLICY_KEY, "EnableLUA"))
    consent_prompt = to_int(registry_value("HKLM", UAC_POLICY_KEY, "ConsentPromptBehaviorAdmin"))

    if enable_lua == 0:
        findings.append(Finding(
            id="SYS-011",
            title="User Account Control is disabled",
            description="UAC is turned off, so any process started by an administrator runs elevated without asking.",
            severity=Severity.HIGH,
            recommendation="Turn UAC back on, and reboot for it to take effect.",
            steps=[
                'Set EnableLUA back to 1.',
                'Reboot. This one only takes effect on restart, and until then the machine is still running without UAC.',
                'While you are there, set ConsentPromptBehaviorAdmin to 5 so administrators are actually prompted.',
            ],
            commands=by_platform(
                windows=[
                    "Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name EnableLUA -Value 1",
                    "Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name ConsentPromptBehaviorAdmin -Value 5",
                    'Restart-Computer',
                ],
            ),
            details={"EnableLUA": enable_lua},
            references=["ATT&CK T1548.002 Bypass User Account Control"],
            module="system",
        ))
    elif consent_prompt == 0:
        findings.append(Finding(
            id="SYS-011",
            title="Administrators elevate without a prompt",
            description="UAC is on but set to elevate administrators silently, which removes the prompt malware has to get past.",
            severity=Severity.MEDIUM,
            recommendation="Set ConsentPromptBehaviorAdmin to 5 (prompt for consent on the secure desktop).",
            steps=[
                'Set ConsentPromptBehaviorAdmin to 5: prompt for consent on the secure desktop.',
                'Use 2 instead if you want a full credential prompt every time.',
            ],
            commands=by_platform(
                windows=[
                    "Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name ConsentPromptBehaviorAdmin -Value 5",
                ],
            ),
            details={"ConsentPromptBehaviorAdmin": consent_prompt},
            references=["ATT&CK T1548.002 Bypass User Account Control"],
            module="system",
        ))

    machine = to_int(registry_value("HKLM", INSTALLER_POLICY_KEY, "AlwaysInstallElevated"))
    user = to_int(registry_value("HKCU", INSTALLER_POLICY_KEY, "AlwaysInstallElevated"))

    # Only dangerous when both halves are set: that combination lets any user
    # install an MSI as SYSTEM, which is a one-command local root.
    if machine == 1 and user == 1:
        findings.append(Finding(
            id="SYS-012",
            title="AlwaysInstallElevated is enabled",
            description="Any user on this machine can install an MSI package as SYSTEM.",
            severity=Severity.CRITICAL,
            recommendation="Turn it off in both hives, then look at what was installed while it was on.",
            steps=[
                'Set the value to 0 in both hives. Either one alone closes the hole, but leave neither behind.',
                'If a group policy sets it, fix it there, or it comes back at the next policy refresh.',
                'Assume anything installed from an MSI while this was on ran as SYSTEM, and look at what was installed.',
            ],
            commands=by_platform(
                windows=[
                    "Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer' -Name AlwaysInstallElevated -Value 0",
                    "Set-ItemProperty -Path 'HKCU:\\SOFTWARE\\Policies\\Microsoft\\Windows\\Installer' -Name AlwaysInstallElevated -Value 0",
                    'gpupdate /force',
                ],
            ),
            details={"HKLM": machine, "HKCU": user},
            references=["ATT&CK T1548.002 Bypass User Account Control"],
            module="system",
        ))
