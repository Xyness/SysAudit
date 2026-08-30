"""Who has an account on this machine, and which of them can take it over."""


from pathlib import Path

from ...host import IS_WINDOWS, by_platform, powershell_json, to_bool
from ...models import Finding, Severity

ADMINISTRATORS_SID = "S-1-5-32-544"


# The last chunk of a Windows account SID is the same on every machine in every
# language, which is the only reliable way to point at the Guest account when
# it might be called Invite or Gast.
GUEST_SID_SUFFIX = "-501"


def _check_uid_zero(findings: list[Finding]) -> None:
    if IS_WINDOWS:
        return

    try:
        passwd = Path("/etc/passwd").read_text()
    except (PermissionError, FileNotFoundError):
        findings.append(Finding(
            id="AUTH-001",
            title="Cannot read /etc/passwd",
            description="Insufficient permissions to read /etc/passwd.",
            severity=Severity.INFO,
            recommendation="Run SysAudit with elevated privileges.",
            steps=[
                'The account list was not readable, so nothing here was checked. Re-run elevated.',
            ],
            commands=[
                'sudo sysaudit run',
            ],
            details={},
            module="auth",
        ))
        return

    uid_zero_users = []
    for line in passwd.splitlines():
        parts = line.split(":")
        if len(parts) >= 3 and parts[2] == "0" and parts[0] != "root":
            uid_zero_users.append(parts[0])

    if uid_zero_users:
        findings.append(Finding(
            id="AUTH-002",
            title="Non-root users with UID 0 detected",
            description=f"Found {len(uid_zero_users)} user(s) with UID 0 besides root: {', '.join(uid_zero_users)}",
            severity=Severity.CRITICAL,
            recommendation="Only root should have UID 0. Remove or reassign UID for these accounts.",
            steps=[
                'Confirm you did not create the account yourself. A second UID 0 account is occasionally deliberate and always worth knowing about.',
                'If it is not yours, look at what it owns and whether it has an SSH key, before you remove it.',
                'Give it an ordinary UID, or delete it outright.',
            ],
            commands=by_platform(
                linux=[
                    "awk -F: '$3 == 0 {print $1}' /etc/passwd",
                    'sudo find / -user <user> -ls 2>/dev/null | head',
                    'sudo cat /home/<user>/.ssh/authorized_keys',
                    'sudo usermod -u 1500 <user>   # or: sudo userdel -r <user>',
                ],
            ),
            details={"users": uid_zero_users},
            references=["ATT&CK T1078.003 Local Accounts"],
            module="auth",
        ))


def _check_no_password(findings: list[Finding]) -> None:
    if IS_WINDOWS:
        return

    try:
        shadow = Path("/etc/shadow").read_text()
    except (PermissionError, FileNotFoundError):
        findings.append(Finding(
            id="AUTH-003",
            title="Cannot read /etc/shadow",
            description="Insufficient permissions to read /etc/shadow.",
            severity=Severity.INFO,
            recommendation="Run SysAudit with sudo to check for passwordless accounts.",
            steps=[
                'Password hashes are root-only by design, so this check needs sudo to say anything at all.',
            ],
            commands=[
                'sudo sysaudit run',
            ],
            details={},
            module="auth",
        ))
        return

    no_pass_users = []
    for line in shadow.splitlines():
        parts = line.split(":")
        if len(parts) >= 2 and parts[1] == "" and parts[0]:
            no_pass_users.append(parts[0])

    if no_pass_users:
        findings.append(Finding(
            id="AUTH-004",
            title="Accounts without passwords detected",
            description=f"Found {len(no_pass_users)} account(s) with empty passwords: {', '.join(no_pass_users)}",
            severity=Severity.CRITICAL,
            recommendation="Set a password on each account, or lock the ones nobody uses.",
            steps=[
                'Set a password on each account listed, or lock it if nobody uses it.',
                'Locking blocks the password but not an SSH key, so check authorized_keys for the same account.',
                'Confirm the password field is no longer empty afterwards.',
            ],
            commands=by_platform(
                linux=[
                    'sudo passwd <user>',
                    'sudo passwd -l <user>   # lock instead, if the account is unused',
                    'sudo awk -F: \'$2 == "" {print $1}\' /etc/shadow',
                ],
            ),
            details={"users": no_pass_users},
            references=["ATT&CK T1078.003 Local Accounts"],
            module="auth",
        ))


def _windows_local_users() -> list[dict]:
    """Local accounts, normalised into the same shape whichever API answered."""
    rows = powershell_json(
        "Get-LocalUser | Select-Object Name,Enabled,PasswordRequired,"
        "@{Name='Sid';Expression={$_.SID.Value}}"
    )
    if rows:
        return [
            {
                "name": str(row.get("Name", "")),
                "enabled": to_bool(row.get("Enabled")),
                "password_required": to_bool(row.get("PasswordRequired")),
                "sid": str(row.get("Sid", "")),
            }
            for row in rows
        ]

    # Get-LocalUser comes from a module that isn't on every edition; WMI is.
    users = []
    for row in powershell_json(
        "Get-CimInstance -ClassName Win32_UserAccount -Filter 'LocalAccount=True' | "
        "Select-Object Name,Disabled,PasswordRequired,SID"
    ):
        disabled = to_bool(row.get("Disabled"))
        users.append({
            "name": str(row.get("Name", "")),
            "enabled": None if disabled is None else not disabled,
            "password_required": to_bool(row.get("PasswordRequired")),
            "sid": str(row.get("SID", "")),
        })
    return users


def _check_local_accounts(findings: list[Finding]) -> None:
    if not IS_WINDOWS:
        return

    users = _windows_local_users()

    passwordless = [u["name"] for u in users if u["enabled"] and u["password_required"] is False]
    if passwordless:
        findings.append(Finding(
            id="AUTH-004",
            title="Accounts without passwords detected",
            description=f"Windows does not require a password for {len(passwordless)} enabled account(s): {', '.join(passwordless)}",
            severity=Severity.CRITICAL,
            recommendation="Set a password on each account, or disable the ones nobody uses.",
            steps=[
                'Set a password, or disable the account if nobody uses it.',
                'Check whether the account is in Administrators, which decides how bad this is.',
                'Windows blocks blank passwords over the network by default but not at the keyboard, so this matters for anyone who can reach the machine physically.',
            ],
            commands=by_platform(
                windows=[
                    "Set-LocalUser -Name '<user>' -Password (Read-Host -AsSecureString 'New password')",
                    "Disable-LocalUser -Name '<user>'",
                    'Get-LocalUser | Select-Object Name, Enabled, PasswordRequired, LastLogon',
                ],
            ),
            details={"users": passwordless},
            references=["ATT&CK T1078.003 Local Accounts"],
            module="auth",
        ))

    guests = [u["name"] for u in users if u["sid"].endswith(GUEST_SID_SUFFIX) and u["enabled"]]
    if guests:
        findings.append(Finding(
            id="AUTH-013",
            title="Guest account is enabled",
            description=f"The built-in guest account ({', '.join(guests)}) can log in.",
            severity=Severity.HIGH,
            recommendation="Disable the guest account.",
            steps=[
                'Disable the account. It exists on every Windows and is meant to stay off.',
                'The command below finds it by SID rather than by name, since it is called Invité or Gast depending on the language of the install.',
            ],
            commands=by_platform(
                windows=[
                    "Get-LocalUser | Where-Object { $_.SID.Value.EndsWith('-501') } | Disable-LocalUser",
                    'Get-LocalUser | Select-Object Name, Enabled, SID',
                ],
            ),
            details={"accounts": guests},
            references=["ATT&CK T1078.003 Local Accounts"],
            module="auth",
        ))

    administrators = [
        {"name": str(row.get("Name", "")), "type": str(row.get("ObjectClass", "")), "source": str(row.get("PrincipalSource", ""))}
        for row in powershell_json(
            # By SID, because this group is called Administrateurs on a French
            # machine and Administratoren on a German one.
            f"Get-LocalGroupMember -SID '{ADMINISTRATORS_SID}' | "
            "Select-Object Name,ObjectClass,PrincipalSource"
        )
        if row.get("Name")
    ]
    if administrators:
        findings.append(Finding(
            id="AUTH-012",
            title="Local administrators inventory",
            description=f"{len(administrators)} account(s) or group(s) hold local administrator rights.",
            severity=Severity.INFO,
            recommendation="Every entry here can take the machine over. Remove the ones that don't need to be there.",
            steps=[
                'Read the list and remove anyone who does not need to take the machine over.',
                'A group in this list matters more than an account: everyone in that group is an administrator too.',
            ],
            commands=by_platform(
                windows=[
                    "Get-LocalGroupMember -SID 'S-1-5-32-544'",
                    "Remove-LocalGroupMember -SID 'S-1-5-32-544' -Member '<account>'",
                ],
            ),
            details={"members": administrators},
            module="auth",
        ))
