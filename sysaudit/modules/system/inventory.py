"""The machine as it is right now: what it is, and what is running on it."""


import platform
import time

import psutil

from ...host import (
    IS_LINUX,
    IS_MACOS,
    IS_WINDOWS,
    by_platform,
    powershell_json,
    run_command as _run,
)
from ...models import Finding, Severity

SUSPICIOUS_SERVICE_NAMES = (
    "miner", "cryptonight", "xmrig", "backdoor", "reverse", "netcat", "ncat",
)


def _uptime() -> str:
    if IS_LINUX:
        return _run(["uptime", "-p"])
    if IS_MACOS:
        return _run(["uptime"])

    try:
        seconds = int(time.time() - psutil.boot_time())
    except (OSError, ValueError):
        return ""

    days, remainder = divmod(max(seconds, 0), 86400)
    hours, remainder = divmod(remainder, 3600)
    minutes = remainder // 60

    parts = []
    if days:
        parts.append(f"{days} day{'s' if days != 1 else ''}")
    if hours:
        parts.append(f"{hours} hour{'s' if hours != 1 else ''}")
    if not days:
        parts.append(f"{minutes} minute{'s' if minutes != 1 else ''}")
    return "up " + ", ".join(parts)


def _check_os_info(findings: list[Finding]) -> None:
    kernel = platform.release()
    os_name = platform.platform()

    findings.append(Finding(
        id="SYS-001",
        title="System information",
        description=f"OS: {os_name}, Kernel: {kernel}",
        severity=Severity.INFO,
        recommendation="Keep your system and kernel up to date.",
        details={"os": os_name, "kernel": kernel, "uptime": _uptime()},
        module="system",
    ))


def _windows_services() -> list[dict]:
    # Win32_Service reports State as a fixed English string, so this reads the
    # same on a Windows installed in any language.
    return powershell_json(
        "Get-CimInstance -ClassName Win32_Service | "
        "Where-Object { $_.State -eq 'Running' } | "
        "Select-Object Name,DisplayName,PathName,StartName",
        timeout=60,
        depth=2,
    )


def _check_services(findings: list[Finding]) -> None:
    if IS_LINUX:
        output = _run(["systemctl", "list-units", "--type=service", "--state=running", "--no-pager", "--no-legend"])
        services = [line.strip() for line in output.splitlines() if line.strip()]
    elif IS_MACOS:
        output = _run(["launchctl", "list"])
        services = [line.strip() for line in output.splitlines() if line.strip()]
    elif IS_WINDOWS:
        services = [
            " ".join(str(svc.get(field, "")) for field in ("Name", "DisplayName", "PathName")).strip()
            for svc in _windows_services()
        ]
    else:
        return

    if not services:
        findings.append(Finding(
            id="SYS-002",
            title="Unable to list running services",
            description="Could not retrieve the list of running services.",
            severity=Severity.INFO,
            recommendation="Ensure systemctl, launchctl or the Windows service database is accessible.",
            steps=[
                'Nothing was inspected here, so treat the service list as unknown rather than empty.',
                'Run the service manager by hand and see what it says.',
                'If it needs privileges you did not have, re-run the audit elevated.',
            ],
            commands=by_platform(
                linux=[
                    'systemctl list-units --type=service --state=running',
                ],
                macos=[
                    'launchctl list',
                ],
                windows=[
                    "Get-Service | Where-Object Status -eq 'Running'",
                ],
            ),
            details={},
            module="system",
        ))
        return

    suspicious = []
    for svc in services:
        svc_lower = svc.lower()
        for keyword in SUSPICIOUS_SERVICE_NAMES:
            if keyword in svc_lower:
                suspicious.append(svc)
                break

    if suspicious:
        findings.append(Finding(
            id="SYS-003",
            title="Suspicious services detected",
            description=f"Found {len(suspicious)} potentially suspicious running service(s).",
            severity=Severity.HIGH,
            recommendation="Investigate and disable unknown or suspicious services.",
            steps=[
                'Read the service definition and note the binary it starts, before touching anything.',
                'Ask the package manager who owns that binary. A binary no package owns, running as a service, is the shape malware takes on a server.',
                'Stop and disable the service, then look for whatever re-creates it: a scheduled job, another service, a startup entry.',
            ],
            commands=by_platform(
                linux=[
                    'systemctl cat <service>',
                    'dpkg -S /path/to/binary   # or: rpm -qf /path/to/binary',
                    'sudo systemctl stop <service> && sudo systemctl disable <service>',
                ],
                macos=[
                    'launchctl print system/<service>',
                    'sudo launchctl bootout system/<service>',
                ],
                windows=[
                    'Get-CimInstance Win32_Service -Filter "Name=\'<service>\'" | Select-Object PathName, StartName',
                    "Stop-Service -Name '<service>' -Force",
                    "Set-Service -Name '<service>' -StartupType Disabled",
                ],
            ),
            details={"suspicious_services": suspicious},
            module="system",
        ))

    findings.append(Finding(
        id="SYS-004",
        title="Running services inventory",
        description=f"{len(services)} services currently running.",
        severity=Severity.INFO,
        recommendation="Review running services periodically.",
        commands=by_platform(
            linux=[
                'systemctl list-units --type=service --state=running --no-pager',
            ],
            macos=[
                'launchctl list',
            ],
            windows=[
                "Get-Service | Where-Object Status -eq 'Running' | Select-Object Name, DisplayName",
            ],
        ),
        details={"count": len(services)},
        module="system",
    ))
