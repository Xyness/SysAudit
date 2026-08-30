"""Filesystem checks: permissions, world-writable files, recent changes."""

from __future__ import annotations

import asyncio
from pathlib import Path

from .. import config
from ..host import (
    IS_WINDOWS,
    WEAK_PRINCIPALS,
    by_platform,
    powershell_json,
    ps_string_arrays,
    run_command as _run,
    run_command_status as _run_status,
    system_drive,
    weak_acl_entries as _weak_acl_entries,
)
from ..models import Finding, Severity

# What the `sysaudit modules` catalogue prints for this module.
SUMMARY = "permissions, world-writable paths, recent changes, shell history"
PRIVILEGE = "partly"

SENSITIVE_FILES = {
    "/etc/passwd": "644",
    "/etc/shadow": "640",
    "/etc/sudoers": "440",
    "/etc/gshadow": "640",
    "/etc/ssh/sshd_config": "600",
}

HISTORY_NAMES = [".bash_history", ".zsh_history", ".python_history", ".mysql_history"]

POWERSHELL_HISTORY = Path("AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt")

# Answer files from an unattended install. They are readable by anyone and they
# routinely still hold the local administrator password used to build the image.
UNATTEND_FILES = (
    ("Windows", "Panther", "Unattend.xml"),
    ("Windows", "Panther", "Unattended.xml"),
    ("Windows", "Panther", "Unattend", "Unattend.xml"),
    ("Windows", "System32", "Sysprep", "unattend.xml"),
    ("Windows", "System32", "Sysprep", "Panther", "unattend.xml"),
    ("unattend.xml",),
)


async def run(findings: list[Finding]) -> None:
    loop = asyncio.get_event_loop()
    await asyncio.gather(
        loop.run_in_executor(None, _check_recently_modified, findings),
        loop.run_in_executor(None, _check_world_writable, findings),
        loop.run_in_executor(None, _check_sensitive_permissions, findings),
        loop.run_in_executor(None, _check_history_files, findings),
        loop.run_in_executor(None, _check_unattend_files, findings),
    )


def _windows_user_profiles() -> list[Path]:
    root = system_drive() / "Users"
    if not root.is_dir():
        return []
    try:
        return [p for p in root.iterdir() if p.is_dir()]
    except (PermissionError, OSError):
        return []


def _report_recently_modified(findings: list[Finding], modified_files: list[str]) -> None:
    if len(modified_files) > 20:
        findings.append(Finding(
            id="FILE-001",
            title="Many system files modified in last 24h",
            description=f"{len(modified_files)} file(s) in system directories were modified in the last 24 hours.",
            severity=Severity.HIGH,
            recommendation="Work out whether an update explains this, then look at whatever it does not.",
            steps=by_platform(
                linux=[
                    'If you updated the system in the last day, this is that update and there is nothing to do.',
                    'If you did not, compare the files against what the package manager expects them to be. Anything modified that no package owns is the interesting part.',
                    'Check the timestamps for a cluster. Files changed within the same minute, outside an update window, is what an install looks like.',
                ],
                windows=[
                    'If Windows Update ran in the last day, this is that update.',
                    'If not, check the files are still the ones Microsoft signed. sfc compares them against the component store.',
                    'Look at the timestamps for a cluster outside an update window.',
                ],
            ),
            commands=by_platform(
                linux=[
                    'sudo debsums -c            # Debian and Ubuntu',
                    'rpm -Va | head -40         # RHEL and Fedora',
                    'ls -lt /etc /usr/bin | head -30',
                ],
                windows=[
                    'sfc /scannow',
                    'Get-ChildItem $env:SystemRoot\\System32 -File | Sort-Object LastWriteTime -Descending | Select-Object -First 20 Name, LastWriteTime',
                    'Get-AuthenticodeSignature <file> | Select-Object Status, SignerCertificate',
                ],
            ),
            details={"count": len(modified_files), "files": modified_files[:30]},
            module="files",
        ))
    elif modified_files:
        findings.append(Finding(
            id="FILE-001",
            title="System files modified in last 24h",
            description=f"{len(modified_files)} file(s) in system directories were modified in the last 24 hours.",
            severity=Severity.MEDIUM,
            recommendation="Work out whether an update explains this, then look at whatever it does not.",
            steps=by_platform(
                linux=[
                    'If you updated the system in the last day, this is that update and there is nothing to do.',
                    'If you did not, compare the files against what the package manager expects them to be. Anything modified that no package owns is the interesting part.',
                    'Check the timestamps for a cluster. Files changed within the same minute, outside an update window, is what an install looks like.',
                ],
                windows=[
                    'If Windows Update ran in the last day, this is that update.',
                    'If not, check the files are still the ones Microsoft signed. sfc compares them against the component store.',
                    'Look at the timestamps for a cluster outside an update window.',
                ],
            ),
            commands=by_platform(
                linux=[
                    'sudo debsums -c            # Debian and Ubuntu',
                    'rpm -Va | head -40         # RHEL and Fedora',
                    'ls -lt /etc /usr/bin | head -30',
                ],
                windows=[
                    'sfc /scannow',
                    'Get-ChildItem $env:SystemRoot\\System32 -File | Sort-Object LastWriteTime -Descending | Select-Object -First 20 Name, LastWriteTime',
                    'Get-AuthenticodeSignature <file> | Select-Object Status, SignerCertificate',
                ],
            ),
            details={"count": len(modified_files), "files": modified_files[:30]},
            module="files",
        ))


def _check_recently_modified(findings: list[Finding]) -> None:
    if IS_WINDOWS:
        rows = powershell_json(
            "@((Join-Path $env:SystemRoot 'System32'), $env:SystemRoot) | "
            "ForEach-Object { Get-ChildItem -LiteralPath $_ -File -Force } | "
            "Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-1) } | Select-Object FullName",
            timeout=120,
        )
        _report_recently_modified(findings, [str(row.get("FullName", "")) for row in rows if row.get("FullName")])
        return

    dirs_to_check = ["/etc", "/bin", "/usr/bin", "/sbin", "/usr/sbin"]
    modified_files: list[str] = []
    unfinished: list[str] = []

    for d in dirs_to_check:
        if not Path(d).is_dir():
            continue
        output, finished = _run_status(
            ["find", d, "-type", "f", "-mtime", "-1", "-not", "-name", "*.log"], timeout=30,
        )
        if output:
            modified_files.extend(output.splitlines())
        if not finished:
            unfinished.append(d)

    _report_unfinished_search(findings, unfinished, "recently modified files")
    _report_recently_modified(findings, modified_files)


def _check_world_writable(findings: list[Finding]) -> None:
    if IS_WINDOWS:
        # Anything a standard user can write into and an installer or service
        # later runs from is a way to become SYSTEM, which is what the
        # world-writable check is really looking for on the other platforms.
        entries = _weak_acl_entries(
            "@($env:ProgramFiles, ${env:ProgramFiles(x86)}) | Where-Object { $_ } | "
            "ForEach-Object { Get-ChildItem -LiteralPath $_ -Directory -Force } | "
            "ForEach-Object { $_.FullName }",
            "Write|Modify|FullControl",
        )
        entries = [e for e in entries if not config.active().is_ignored(e.get("Path", ""))]
        if entries:
            findings.append(Finding(
                id="FILE-002",
                title="Program directories writable by any user",
                description=f"{len(entries)} directory(ies) under Program Files can be modified by ordinary users.",
                severity=Severity.HIGH,
                recommendation="Take the write permission back from ordinary users.",
                steps=[
                    'Anything a standard user can write into, and that an installer or a service later runs from, is a way to become SYSTEM. That is what this is really about.',
                    'Take the write permission back from Users. The command below names the group by SID, since it is called Utilisateurs or Benutzer depending on the language of the install.',
                    'Find out how it got that permission. Usually an installer set it, and re-running that installer will set it again.',
                ],
                commands=by_platform(
                    windows=[
                        'icacls "C:\\Program Files\\Vendor"',
                        'icacls "C:\\Program Files\\Vendor" /remove:g *S-1-5-32-545',
                        'icacls "C:\\Program Files\\Vendor" /inheritance:e',
                    ],
                ),
                details={"count": len(entries), "entries": entries[:30]},
                references=["ATT&CK T1574 Hijack Execution Flow"],
                module="files",
            ))
        return

    sensitive_dirs = ["/etc", "/usr", "/var"]
    world_writable: list[str] = []
    unfinished: list[str] = []

    for d in sensitive_dirs:
        if not Path(d).is_dir():
            continue
        output, finished = _run_status(
            ["find", d, "-type", "f", "-perm", "-o+w", "-not", "-path", "*/proc/*"],
            timeout=30,
        )
        if output:
            world_writable.extend(output.splitlines())
        if not finished:
            unfinished.append(d)

    _report_unfinished_search(findings, unfinished, "world-writable files")

    world_writable = config.active().keep_paths(world_writable)

    if world_writable:
        findings.append(Finding(
            id="FILE-002",
            title="World-writable files in sensitive directories",
            description=f"{len(world_writable)} world-writable file(s) found in system directories.",
            severity=Severity.HIGH,
            recommendation="Take the world-write bit off, and check what runs these files.",
            steps=[
                'Take the world-write bit off each file.',
                'Check whether anything running as root reads or executes those files. A world-writable script in a root cron job is a root shell for any user on the machine.',
                'Look at who owns them and how they got that way, or the next package install puts them back.',
            ],
            commands=by_platform(
                linux=[
                    'sudo chmod o-w <file>',
                    'sudo find /etc /usr /var -xdev -type f -perm -o+w -ls',
                    'sudo find /etc /usr /var -xdev -type f -perm -o+w -exec chmod o-w {} +',
                ],
            ),
            details={"count": len(world_writable), "files": world_writable[:30]},
            references=["ATT&CK T1574 Hijack Execution Flow"],
            module="files",
        ))


def _check_sensitive_permissions(findings: list[Finding]) -> None:
    if IS_WINDOWS:
        # The registry hives hold the password hashes. A shadow copy plus a
        # readable SAM is all CVE-2021-36934 ever needed.
        entries = _weak_acl_entries(
            r"@('SAM','SYSTEM','SECURITY') | "
            r"ForEach-Object { Join-Path $env:SystemRoot ('System32\config\' + $_) } | "
            r"Where-Object { Test-Path -LiteralPath $_ }",
            "Read|FullControl",
            timeout=60,
        )
        if entries:
            findings.append(Finding(
                id="FILE-003",
                title="Registry hives readable by any user",
                description=f"{len(entries)} of the SAM, SYSTEM and SECURITY hives can be read by ordinary users.",
                severity=Severity.CRITICAL,
                recommendation="Reset the ACL, then delete the shadow copies taken while it was wrong.",
                steps=[
                    'Reset the ACL on the hives. These files hold the local password hashes, and a readable SAM is the whole of CVE-2021-36934.',
                    'Delete the existing shadow copies. This is the part people skip: a copy taken while the ACL was wrong is still readable afterwards, which is exactly how the bug was exploited.',
                    "Assume the local hashes were exposed and change the local account passwords, including the administrator's.",
                ],
                commands=by_platform(
                    windows=[
                        'icacls %windir%\\system32\\config\\SAM',
                        'icacls %windir%\\system32\\config\\*.* /reset',
                        'vssadmin list shadows',
                        'vssadmin delete shadows /all',
                    ],
                ),
                details={"entries": entries},
                module="files",
            ))
        return

    issues: list[dict] = []

    for filepath, expected_perms in SENSITIVE_FILES.items():
        p = Path(filepath)
        if not p.exists():
            continue

        try:
            actual = oct(p.stat().st_mode)[-3:]
            expected_int = int(expected_perms, 8)
            actual_int = int(actual, 8)

            if actual_int > expected_int:
                issues.append({
                    "file": filepath,
                    "expected": expected_perms,
                    "actual": actual,
                })
        except (PermissionError, OSError):
            pass

    if issues:
        findings.append(Finding(
            id="FILE-003",
            title="Overly permissive file permissions",
            description=f"{len(issues)} sensitive file(s) have permissions more permissive than recommended.",
            severity=Severity.HIGH,
            recommendation="Restrict permissions on sensitive files to their recommended values.",
            steps=[
                'Put each file back to the mode listed in the evidence below.',
                'Check the owner and group as well as the mode. A /etc/shadow that is mode 640 but owned by the wrong group is still readable by the wrong people.',
                'If a configuration management tool sets these, fix it there too.',
            ],
            commands=by_platform(
                linux=[
                    "stat -c '%a %U:%G %n' /etc/shadow /etc/passwd /etc/sudoers /etc/gshadow",
                    'sudo chmod 640 /etc/shadow && sudo chown root:shadow /etc/shadow',
                    'sudo chmod 644 /etc/passwd && sudo chown root:root /etc/passwd',
                    'sudo chmod 440 /etc/sudoers && sudo chown root:root /etc/sudoers',
                ],
            ),
            details={"files": issues},
            module="files",
        ))


def _check_history_files(findings: list[Finding]) -> None:
    if IS_WINDOWS:
        histories = [p / POWERSHELL_HISTORY for p in _windows_user_profiles()]
        histories = [p for p in histories if p.is_file()]
        if not histories:
            return

        entries = []
        for array in ps_string_arrays(str(p) for p in histories):
            entries.extend(_weak_acl_entries(array, "Read|Write|Modify|FullControl", timeout=60))
        if entries:
            findings.append(Finding(
                id="FILE-004",
                title="Readable history files detected",
                description=f"{len(entries)} PowerShell history file(s) can be read by other users.",
                severity=Severity.MEDIUM,
                recommendation="PowerShell history is stored in plain text and often contains credentials. Restrict it to its owner.",
                steps=[
                    'Read the file before you restrict it. Anything typed on a command line lives there in plain text, including the password somebody pasted into a connection string six months ago.',
                    'Change any credential you find in it. Restricting the file does not un-leak what was already readable.',
                    'Restrict it to its owner, and consider turning history off for shells where you type secrets.',
                ],
                commands=by_platform(
                    windows=[
                        'Get-Content (Get-PSReadLineOption).HistorySavePath',
                        'icacls (Get-PSReadLineOption).HistorySavePath /inheritance:r /grant:r "$env:USERNAME:(R,W)"',
                        'Set-PSReadLineOption -HistorySaveStyle SaveNothing   # for this session',
                    ],
                ),
                details={"entries": entries[:20]},
                references=["ATT&CK T1552.003 Bash History"],
                module="files",
            ))
        return

    try:
        passwd = Path("/etc/passwd").read_text()
    except (PermissionError, FileNotFoundError):
        return

    exposed: list[dict] = []

    for line in passwd.splitlines():
        parts = line.split(":")
        if len(parts) < 6:
            continue

        home = parts[5]
        username = parts[0]
        shell = parts[6] if len(parts) > 6 else ""

        if shell in ("/usr/sbin/nologin", "/bin/false", "/sbin/nologin"):
            continue

        for hist_name in HISTORY_NAMES:
            hist_path = Path(home) / hist_name
            try:
                if hist_path.exists():
                    mode = oct(hist_path.stat().st_mode)[-3:]
                    if int(mode, 8) & 0o044:
                        exposed.append({
                            "user": username,
                            "file": str(hist_path),
                            "permissions": mode,
                        })
            except (PermissionError, OSError):
                pass

    if exposed:
        findings.append(Finding(
            id="FILE-004",
            title="Readable history files detected",
            description=f"{len(exposed)} history file(s) are readable by other users.",
            severity=Severity.MEDIUM,
            recommendation="Read them for credentials first, then restrict them to their owner.",
            steps=[
                'Read the files first. Shell history holds whatever was typed, and a password given on a command line is in there verbatim.',
                'Change any credential you find. Fixing the permissions does not undo who has already read it.',
                'Set the mode to 600 and check the home directory itself is not group readable.',
            ],
            commands=by_platform(
                linux=[
                    'chmod 600 ~/.bash_history ~/.zsh_history 2>/dev/null',
                    "sudo find /home -maxdepth 2 -name '.*history' -perm /044 -ls",
                    "sudo find /home -maxdepth 2 -name '.*history' -exec chmod 600 {} +",
                    'chmod 750 ~',
                ],
            ),
            details={"files": exposed},
            references=["ATT&CK T1552.003 Bash History"],
            module="files",
        ))


def _check_unattend_files(findings: list[Finding]) -> None:
    if not IS_WINDOWS:
        return

    root = system_drive()
    found = []
    with_password = False

    for relative in UNATTEND_FILES:
        path = root.joinpath(*relative)
        try:
            if not path.is_file():
                continue
            found.append(str(path))
            if "password" in path.read_text(errors="replace").lower():
                with_password = True
        except (PermissionError, OSError):
            found.append(str(path))

    if not found:
        return

    example_file = found[0]
    findings.append(Finding(
        id="FILE-005",
        title="Unattended install answer file left on disk",
        description=(
            f"{len(found)} answer file(s) from the original install are still there, and at least one contains a password field."
            if with_password
            else f"{len(found)} answer file(s) from the original install are still there."
        ),
        severity=Severity.HIGH if with_password else Severity.MEDIUM,
        recommendation="Delete these files once the machine is deployed. They are readable by every user.",
        steps=[
            'Read the file. Answer files often carry the local administrator password used to build the image, and often in plain text.',
            'If there is a password in it, change that password everywhere it was used. The same image usually produced more than one machine, so it is probably the same password on all of them.',
            'Delete the file. The install is over and nothing needs it any more.',
        ],
        commands=by_platform(
            windows=[
                f"Select-String -Path '{example_file}' -Pattern 'Password' -Context 1",
                f"Remove-Item '{example_file}' -Force",
                'Get-ChildItem C:\\ -Include unattend.xml,sysprep.xml,Unattended.xml -Recurse -ErrorAction SilentlyContinue',
            ],
        ),
        details={"files": found, "contains_password": with_password},
        references=["ATT&CK T1552.001 Credentials In Files"],
        module="files",
    ))


def _report_unfinished_search(findings: list[Finding], directories: list[str], what: str) -> None:
    """Say when a walk was stopped rather than letting it read as nothing found.

    Both of the searches in this module are given a clock so that one slow
    filesystem cannot hold up the audit. When that clock runs out the command
    comes back with nothing, which is the same thing it comes back with on a
    machine that has nothing to find.
    """
    if not directories:
        return

    findings.append(Finding(
        id="FILE-006",
        title=f"The search for {what} did not finish",
        description=(
            f"{len(directories)} director{'ies were' if len(directories) > 1 else 'y was'} still "
            f"being walked when the timeout was reached: {', '.join(directories)}. Whatever is "
            "under them was not checked."
        ),
        severity=Severity.INFO,
        recommendation="Run the search by hand, where it can take as long as it needs.",
        steps=[
            'The timeout exists so one slow filesystem cannot hold up the whole audit. A network mount, or a filesystem with a very large number of small files, is the usual reason it is reached.',
            'The result is not that there was nothing there. It is that nobody looked, and the score above is optimistic by exactly that much.',
            'The commands below are the same searches with no clock on them.',
        ],
        commands=by_platform(
            linux=[
                'sudo find /etc /usr /var -xdev -type f -perm -o+w -ls',
                'sudo find /etc /bin /usr/bin /sbin /usr/sbin -type f -mtime -1',
            ],
        ),
        details={"directories": directories, "search": what},
        module="files",
    ))
