"""What this machine asks of a password before it accepts one."""


from pathlib import Path

from ...host import IS_LINUX, IS_WINDOWS, by_platform, powershell_json, to_int
from ...models import Finding, Severity

def _report_unreadable_policy(findings: list[Finding], source: str) -> None:
    """Say the policy was not read, rather than letting silence read as a pass."""
    findings.append(Finding(
        id="AUTH-022",
        title="Cannot read the password policy",
        description=(
            f"{source} was not readable, so the minimum length and the expiry this machine asks "
            "for were not checked."
        ),
        severity=Severity.INFO,
        recommendation="Read it yourself, and remember pam_pwquality is the half that is enforced.",
        steps=[
            'Nothing was compared against anything here. Read this as unknown rather than as a policy that passed.',
            'PASS_MIN_LEN in login.defs is advisory on most distributions: the number that actually gets enforced comes from pam_pwquality.',
        ],
        commands=by_platform(
            linux=[
                'sudo cat /etc/login.defs | grep -E "^PASS_"',
                'sudo cat /etc/security/pwquality.conf',
            ],
            windows=[
                'net accounts',
                '([ADSI]("WinNT://" + $env:COMPUTERNAME)).MinPasswordLength',
            ],
        ),
        details={"source": source},
        module="auth",
    ))


def _check_windows_password_policy(findings: list[Finding]) -> None:
    # The WinNT provider answers with numbers rather than the translated text
    # 'net accounts' prints, and it answers without administrator rights.
    rows = powershell_json(
        "$c = [ADSI]('WinNT://' + $env:COMPUTERNAME); "
        "[pscustomobject]@{ "
        "MinPasswordLength = $c.MinPasswordLength.Value; "
        "MaxPasswordAge = $c.MaxPasswordAge.Value; "
        "PasswordHistoryLength = $c.PasswordHistoryLength.Value; "
        "LockoutThreshold = $c.MaxBadPasswordsAllowed.Value }"
    )
    if not rows:
        # The WinNT provider answers without administrator rights, so nothing
        # coming back means the query itself failed. Reporting that as a policy
        # with no weaknesses would be the same mistake one platform over.
        _report_unreadable_policy(findings, "the local account policy")
        return

    min_len = to_int(rows[0].get("MinPasswordLength"))
    lockout_threshold = to_int(rows[0].get("LockoutThreshold"))
    history = to_int(rows[0].get("PasswordHistoryLength"))

    issues = []
    if min_len is not None and min_len < 8:
        issues.append(f"Minimum password length is {min_len} (recommended: >= 12)")
    if lockout_threshold == 0:
        issues.append("No account lockout threshold, so passwords can be guessed indefinitely")

    if issues:
        findings.append(Finding(
            id="AUTH-011",
            title="Weak password policy detected",
            description="The local account policy leaves passwords easier to guess than it should.",
            severity=Severity.MEDIUM,
            recommendation="Raise the minimum password length and set a lockout threshold.",
            steps=[
                'Raise the minimum length. Length is what makes a password hard to guess; complexity rules mostly produce Password1!.',
                'Set a lockout threshold so an attacker gets a handful of attempts rather than unlimited ones.',
                'Existing passwords keep working. The policy only applies the next time somebody sets one.',
            ],
            commands=by_platform(
                windows=[
                    'net accounts /minpwlen:12 /lockoutthreshold:10 /lockoutduration:15',
                    'net accounts',
                ],
            ),
            details={
                "issues": issues,
                "min_length": min_len,
                "lockout_threshold": lockout_threshold,
                "history_length": history,
            },
            module="auth",
        ))


def _check_password_policy(findings: list[Finding]) -> None:
    if IS_WINDOWS:
        _check_windows_password_policy(findings)
        return

    if not IS_LINUX:
        return

    login_defs = Path("/etc/login.defs")
    try:
        content = login_defs.read_text(errors="replace")
    except (PermissionError, FileNotFoundError):
        _report_unreadable_policy(findings, str(login_defs))
        return

    max_days = None
    min_days = None
    min_len = None

    for line in content.splitlines():
        stripped = line.strip()
        if stripped.startswith("#") or not stripped:
            continue
        parts = stripped.split()
        if len(parts) >= 2:
            if parts[0] == "PASS_MAX_DAYS":
                max_days = to_int(parts[1], max_days)
            elif parts[0] == "PASS_MIN_DAYS":
                min_days = to_int(parts[1], min_days)
            elif parts[0] == "PASS_MIN_LEN":
                min_len = to_int(parts[1], min_len)

    issues = []
    if max_days is not None and max_days > 365:
        issues.append(f"PASS_MAX_DAYS is {max_days} (recommended: <= 90)")
    if max_days is not None and max_days == 99999:
        issues.append("Password expiration is effectively disabled (PASS_MAX_DAYS=99999)")
    if min_len is not None and min_len < 8:
        issues.append(f"PASS_MIN_LEN is {min_len} (recommended: >= 12)")

    if issues:
        findings.append(Finding(
            id="AUTH-011",
            title="Weak password policy detected",
            description="Password policy in /etc/login.defs has potential weaknesses.",
            severity=Severity.MEDIUM,
            recommendation="Raise the minimum length, and set an expiry that is a number rather than 99999.",
            steps=[
                'Set the values in /etc/login.defs. They apply to accounts created from now on.',
                'PASS_MIN_LEN in login.defs is advisory on most distributions: the number that actually gets enforced comes from pam_pwquality, so set it there too.',
                'Existing passwords are unaffected. Ask people to change them, or set an expiry on the accounts that matter.',
            ],
            commands=by_platform(
                linux=[
                    "sudo sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS   90/' /etc/login.defs",
                    'sudo apt install libpam-pwquality',
                    "grep -E 'minlen|retry' /etc/security/pwquality.conf",
                    'sudo chage -M 90 <user>',
                ],
            ),
            details={"issues": issues, "max_days": max_days, "min_days": min_days, "min_len": min_len},
            module="auth",
        ))
