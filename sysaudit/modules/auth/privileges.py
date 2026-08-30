"""Elevation without a password, and the remote desktop that lets people in."""


from pathlib import Path

from ...host import IS_WINDOWS, by_platform, elevation_hint, registry_value, to_int
from ...models import Finding, Severity

TERMINAL_SERVER_KEY = r"SYSTEM\CurrentControlSet\Control\Terminal Server"


RDP_STATION_KEY = TERMINAL_SERVER_KEY + r"\WinStations\RDP-Tcp"


def _check_sudoers(findings: list[Finding]) -> None:
    if IS_WINDOWS:
        return

    sudoers_path = Path("/etc/sudoers")
    nopasswd_users = []
    read_something = False

    try:
        content = sudoers_path.read_text(errors="replace")
        read_something = True
        for line in content.splitlines():
            stripped = line.strip()
            if stripped and not stripped.startswith("#") and "NOPASSWD" in stripped:
                nopasswd_users.append(stripped)
    except (PermissionError, FileNotFoundError):
        pass

    sudoers_d = Path("/etc/sudoers.d")
    if sudoers_d.is_dir():
        try:
            for f in sudoers_d.iterdir():
                if f.is_file():
                    try:
                        content = f.read_text(errors="replace")
                        read_something = True
                        for line in content.splitlines():
                            stripped = line.strip()
                            if stripped and not stripped.startswith("#") and "NOPASSWD" in stripped:
                                nopasswd_users.append(f"{f.name}: {stripped}")
                    except PermissionError:
                        pass
        except PermissionError:
            pass

    if not read_something:
        # /etc/sudoers is mode 440 and owned by root, so an unprivileged run
        # reads none of it and finds no NOPASSWD rules — which is the same
        # answer it would give on a machine that has none.
        findings.append(Finding(
            id="AUTH-021",
            title="Cannot read the sudo rules",
            description=(
                "Neither /etc/sudoers nor anything in /etc/sudoers.d was readable, so this "
                "machine's sudo rules were not checked. No NOPASSWD rule was found because none "
                "was looked at."
            ),
            severity=Severity.INFO,
            recommendation="Re-run elevated. This check says nothing at all without it.",
            steps=[
                'sudoers is mode 440 and owned by root, which is correct and which is why this check needs root to say anything.',
                'The rule worth finding is NOPASSWD: ALL, which is a root shell for that user with no password in the way.',
                elevation_hint(),
            ],
            commands=by_platform(
                linux=['sudo grep -r NOPASSWD /etc/sudoers /etc/sudoers.d/'],
            ),
            details={},
            module="auth",
        ))
        return

    if nopasswd_users:
        findings.append(Finding(
            id="AUTH-010",
            title="NOPASSWD sudo rules detected",
            description=f"Found {len(nopasswd_users)} sudo rule(s) that do not require a password.",
            severity=Severity.MEDIUM,
            recommendation="Require password authentication for sudo where possible.",
            steps=[
                "Read each rule. NOPASSWD: ALL is a root shell for that user with no password in the way, which makes their session as valuable as root's.",
                'Narrow each rule to the specific commands that genuinely need it, or drop it.',
                'Edit through visudo and validate before saving. A syntax error in sudoers locks everyone out of sudo, including you.',
            ],
            commands=by_platform(
                linux=[
                    'sudo grep -r NOPASSWD /etc/sudoers /etc/sudoers.d/',
                    'sudo visudo -f /etc/sudoers.d/<file>',
                    'sudo visudo -c',
                    'sudo -l -U <user>   # what that user can actually do',
                ],
            ),
            details={"rules": nopasswd_users},
            references=["ATT&CK T1548.003 Sudo and Sudo Caching"],
            module="auth",
        ))


def _check_remote_desktop(findings: list[Finding]) -> None:
    if not IS_WINDOWS:
        return

    rdp_denied = to_int(registry_value("HKLM", TERMINAL_SERVER_KEY, "fDenyTSConnections"))
    if rdp_denied != 0:
        return

    network_level_auth = to_int(registry_value("HKLM", RDP_STATION_KEY, "UserAuthentication"))
    if network_level_auth == 0:
        findings.append(Finding(
            id="AUTH-014",
            title="Remote Desktop accepts connections before authentication",
            description="RDP is enabled with Network Level Authentication turned off, so a session starts before anyone proves who they are.",
            severity=Severity.HIGH,
            recommendation="Require Network Level Authentication, then restart the Remote Desktop service.",
            steps=[
                'Turn Network Level Authentication back on. Without it, a session is set up before anyone proves who they are, which is what made BlueKeep reachable.',
                'Restart the Remote Desktop service, or reboot, for it to take effect.',
                'Check that every client that connects supports NLA. Anything modern does.',
            ],
            commands=by_platform(
                windows=[
                    "Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -Name UserAuthentication -Value 1",
                    'Restart-Service TermService -Force',
                ],
            ),
            details={"UserAuthentication": network_level_auth},
            references=["ATT&CK T1021.001 Remote Desktop Protocol"],
            module="auth",
        ))
