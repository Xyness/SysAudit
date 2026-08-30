"""The SSH keys that are allowed to log in here."""


import os
from pathlib import Path

from ...host import IS_WINDOWS, by_platform, system_drive
from ...models import Finding, Severity

def _windows_ssh_key_files() -> list[Path]:
    profiles_root = system_drive() / "Users"
    key_files = []

    if profiles_root.is_dir():
        try:
            for profile in profiles_root.iterdir():
                candidate = profile / ".ssh" / "authorized_keys"
                if candidate.is_file():
                    key_files.append(candidate)
        except (PermissionError, OSError):
            pass

    return key_files


def _count_keys(path: Path) -> int:
    try:
        return sum(1 for line in path.read_text(errors="replace").splitlines() if line.strip() and not line.startswith("#"))
    except (PermissionError, OSError):
        return 0


def _check_ssh_keys(findings: list[Finding]) -> None:
    users_with_keys = []

    if IS_WINDOWS:
        for path in _windows_ssh_key_files():
            key_count = _count_keys(path)
            if key_count:
                users_with_keys.append({"user": path.parent.parent.name, "keys": key_count, "path": str(path)})
        privileged_keys = Path(os.environ.get("ProgramData", str(system_drive() / "ProgramData"))) / "ssh" / "administrators_authorized_keys"
    else:
        try:
            passwd = Path("/etc/passwd").read_text()
        except (PermissionError, FileNotFoundError):
            return

        for line in passwd.splitlines():
            parts = line.split(":")
            if len(parts) >= 6:
                username = parts[0]
                home = parts[5]
                auth_keys = Path(home) / ".ssh" / "authorized_keys"
                try:
                    if auth_keys.exists() and auth_keys.stat().st_size > 0:
                        key_count = _count_keys(auth_keys)
                        if key_count > 0:
                            users_with_keys.append({"user": username, "keys": key_count, "path": str(auth_keys)})
                except (PermissionError, OSError):
                    pass
        privileged_keys = Path("/root/.ssh/authorized_keys")

    if users_with_keys:
        findings.append(Finding(
            id="AUTH-005",
            title="SSH authorized keys found",
            description=f"{len(users_with_keys)} user(s) have SSH authorized_keys configured.",
            severity=Severity.LOW,
            recommendation="Review authorized SSH keys periodically. Remove unused keys.",
            steps=[
                'Read each authorized_keys file and check you recognise the comment at the end of every line. That comment is usually user@machine and is the only clue to whose key it is.',
                'Remove the ones you cannot account for. A key you do not recognise is a login you do not control.',
                'Tighten the permissions while you are in there: sshd refuses to use a key file that is group or world writable, and silently.',
            ],
            commands=by_platform(
                linux=[
                    'ssh-keygen -lf ~/.ssh/authorized_keys',
                    'chmod 700 ~/.ssh && chmod 600 ~/.ssh/authorized_keys',
                ],
                windows=[
                    'Get-Content $env:USERPROFILE\\.ssh\\authorized_keys',
                ],
            ),
            details={"users": users_with_keys},
            references=["ATT&CK T1098.004 SSH Authorized Keys"],
            module="auth",
        ))

    try:
        if privileged_keys.exists() and privileged_keys.stat().st_size > 0:
            findings.append(Finding(
                id="AUTH-006",
                title="Administrative SSH keys are configured",
                description=f"{privileged_keys} grants SSH access with administrative rights.",
                severity=Severity.MEDIUM,
                recommendation="Log in as a regular user and elevate afterwards, rather than authenticating straight into an administrative account.",
                steps=by_platform(
                    linux=[
                        'Prefer logging in as an ordinary user and elevating with sudo, which leaves a trace of who did what. A direct root login leaves none.',
                        'Turn off root SSH login in sshd_config.',
                        'Test the change from a second session before you close the one you are using. A broken sshd config plus a closed session is a trip to the console.',
                    ],
                    windows=[
                        'Remove the keys from administrators_authorized_keys that you cannot account for.',
                        'That file grants SSH access with administrative rights to anyone holding the matching key, and it applies to every administrator account at once.',
                        'Prefer connecting as an ordinary account and elevating afterwards.',
                    ],
                ),
                commands=by_platform(
                    linux=[
                        "sudo sed -i 's/^#\\?PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config",
                        'sudo sshd -t && sudo systemctl restart ssh',
                        'sudo cat /root/.ssh/authorized_keys',
                    ],
                    windows=[
                        'Get-Content $env:ProgramData\\ssh\\administrators_authorized_keys',
                        'icacls $env:ProgramData\\ssh\\administrators_authorized_keys',
                    ],
                ),
                details={"path": str(privileged_keys)},
                references=["ATT&CK T1098.004 SSH Authorized Keys"],
                module="auth",
            ))
    except (PermissionError, OSError):
        pass
