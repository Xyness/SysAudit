"""What the ssh daemon will let in, which is not the same question as the
permissions on the file that says so."""


import os
from pathlib import Path

from ...host import (
    IS_WINDOWS,
    by_platform,
    elevation_hint,
    run_command as _run,
    system_drive,
    to_int,
)
from ...models import Finding, Severity

# Where the daemon lives, in the order worth trying. sshd -T is the answer that
# counts and it is not usually on PATH.
SSHD_BINARIES = ("/usr/sbin/sshd", "/usr/local/sbin/sshd", "/usr/sbin/openssh-sshd", "sshd")


SSHD_CONFIG_PATHS = ("/etc/ssh/sshd_config", "/usr/local/etc/ssh/sshd_config")


# Ciphers with a CBC mode, MACs built on MD5 or truncated to 96 bits, and key
# exchanges resting on SHA-1 or on a 1024-bit group. All of them are still
# accepted by an OpenSSH that was told to accept them, and all of them are
# there because something ancient needed them once.
WEAK_SSH_ALGORITHMS = {
    "ciphers": ("-cbc", "arcfour", "3des", "none"),
    "macs": ("md5", "-96", "ripemd160", "none"),
    "kexalgorithms": ("sha1", "group1-", "group-exchange-sha1"),
}


# Settings that are not the way in on their own, but each of which removes
# something that was in the way. The value is what makes the entry fire.
SSHD_RISKY_SETTINGS = (
    ("hostbasedauthentication", "yes",
     "trusts the client host to vouch for its own users, so one compromised machine is all of them"),
    ("permituserenvironment", "yes",
     "lets a key set environment variables at login, LD_PRELOAD included"),
    ("usepam", "no",
     "skips the account and session checks, so an expired or locked account can still log in"),
    ("x11forwarding", "yes",
     "gives a session on the far end a route back to this machine's display"),
    ("gatewayports", "yes",
     "lets a forwarded port be opened on every interface rather than on loopback"),
)


def _parse_sshd_dump(output: str) -> dict[str, str]:
    """`sshd -T` output, which is one lowercase setting and its value per line."""
    settings: dict[str, str] = {}
    for line in output.splitlines():
        key, _, value = line.strip().partition(" ")
        if key:
            # Repeated keys are how sshd -T prints a list. The first wins for
            # everything this reads, and the list ones are joined back up.
            key = key.lower()
            settings[key] = f"{settings[key]},{value.strip()}" if key in settings else value.strip()
    return settings


def _parse_sshd_file(path: Path, depth: int = 0) -> dict[str, str]:
    """A config file as written, following Include and stopping at Match.

    Stopping at the first Match matters: everything under one applies to some
    users and not others, and reading `PasswordAuthentication yes` out of a
    Match block as though it were the global setting says the opposite of what
    the file says.
    """
    settings: dict[str, str] = {}
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except (OSError, UnicodeError):
        return settings

    for raw in lines:
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue

        key, _, value = line.replace("=", " ", 1).partition(" ")
        key = key.strip().lower()
        value = value.strip()

        if key == "match":
            break

        if key == "include" and depth < 3:
            for pattern in value.split():
                candidate = Path(pattern)
                try:
                    # Relative to the including file's directory, which is what
                    # sshd does, and anchored properly when it is absolute so
                    # that a drive letter works the same as a leading slash.
                    if candidate.is_absolute():
                        base = Path(candidate.anchor)
                        relative = candidate.relative_to(candidate.anchor)
                    else:
                        base, relative = path.parent, candidate
                    included = sorted(base.glob(str(relative)))
                except (OSError, ValueError):
                    continue
                for child in included:
                    # A drop-in that sets something the main file also sets
                    # loses, because sshd keeps the first value it is given.
                    for k, v in _parse_sshd_file(child, depth + 1).items():
                        settings.setdefault(k, v)
            continue

        if key:
            settings.setdefault(key, value)

    return settings


def _sshd_settings() -> tuple[dict[str, str], str, bool]:
    """The ssh daemon's configuration: what it is, where it came from, how sure.

    `sshd -T` prints the configuration the daemon will actually use, with the
    Include directives followed, the compiled-in defaults filled in and the
    values normalised. Reading the file gets none of that, and the difference
    is not academic: PasswordAuthentication defaults to yes, so a file that
    does not mention it and a file that turns it off look identical.

    It needs the host keys, which means root, so the file is the fallback and
    the third return value says which of the two this is.
    """
    if not IS_WINDOWS:
        for exe in SSHD_BINARIES:
            output = _run([exe, "-T"], timeout=15)
            if output and "\n" in output:
                return _parse_sshd_dump(output), f"{exe} -T", True

    if IS_WINDOWS:
        candidates = [Path(os.environ.get("ProgramData", str(system_drive() / "ProgramData"))) / "ssh" / "sshd_config"]
    else:
        candidates = [Path(p) for p in SSHD_CONFIG_PATHS]

    for path in candidates:
        settings = _parse_sshd_file(path)
        if settings:
            return settings, str(path), False

    return {}, "", False


def _weak_algorithms(settings: dict[str, str]) -> list[str]:
    found = []
    for setting, markers in WEAK_SSH_ALGORITHMS.items():
        value = settings.get(setting, "")
        for item in value.split(","):
            item = item.strip()
            if item and any(marker in item.lower() for marker in markers):
                found.append(f"{setting}: {item}")
    return found


def _check_sshd_config(findings: list[Finding]) -> None:
    """What the ssh daemon will let in.

    Elsewhere the tool checks sshd_config's permissions. This checks what it
    says, which is the part that decides whether the machine can be logged into
    from the other side of the world with a password.
    """
    settings, source, resolved = _sshd_settings()
    if not settings:
        # No config anywhere means no ssh server, which is not a finding.
        return

    root_login = settings.get("permitrootlogin", "").lower()
    passwords = settings.get("passwordauthentication", "").lower() == "yes"
    evidence = {"source": source, "resolved": resolved}

    if root_login == "yes":
        # Both halves together is the whole path: a name everybody knows, a
        # secret that can be guessed, and no other step in between.
        critical = passwords
        findings.append(Finding(
            id="AUTH-015",
            title="SSH allows root to log in" + (" with a password" if critical else ""),
            description=(
                "PermitRootLogin is yes"
                + (", and PasswordAuthentication is yes with it. Anyone who can reach this port can "
                   "try to guess the root password, from anywhere, forever."
                   if critical else
                   ". The most valuable account on the machine can be authenticated to directly.")
            ),
            severity=Severity.CRITICAL if critical else Severity.HIGH,
            recommendation="Log in as an ordinary user and elevate afterwards.",
            steps=[
                'Turn root login off. Log in as yourself and use sudo, which also leaves a record of who did what; a direct root login leaves none.',
                'If something automated logs in as root, give it a key and prohibit-password rather than a password. That is what prohibit-password is for.',
                'Test the change from a second session before you close the one you are in. A broken sshd config plus a closed session is a trip to the console.',
            ],
            commands=by_platform(
                linux=[
                    "sudo sed -i 's/^#\\?PermitRootLogin.*/PermitRootLogin prohibit-password/' /etc/ssh/sshd_config",
                    'sudo sshd -t && sudo systemctl restart ssh',
                    'sudo sshd -T | grep -i permitrootlogin',
                ],
                windows=[
                    'notepad $env:ProgramData\\ssh\\sshd_config',
                    'Restart-Service sshd',
                ],
            ),
            details={**evidence, "permitrootlogin": root_login, "passwordauthentication": settings.get("passwordauthentication", "")},
            references=["ATT&CK T1021.004 SSH"],
            module="auth",
        ))

    if settings.get("permitemptypasswords", "").lower() == "yes":
        findings.append(Finding(
            id="AUTH-016",
            title="SSH accepts accounts with an empty password",
            description=(
                "PermitEmptyPasswords is yes. Any account on this machine whose password field is "
                "empty can be logged into over the network with no secret at all."
            ),
            severity=Severity.CRITICAL,
            recommendation="Turn it off, then find out which accounts have no password.",
            steps=[
                'Turn the setting off first. It takes one line and it closes the door.',
                'Then find the accounts it applied to. A service account created without a password is the usual way this becomes a way in.',
                'This setting has no legitimate use on a machine anything can reach.',
            ],
            commands=by_platform(
                linux=[
                    "sudo sed -i 's/^#\\?PermitEmptyPasswords.*/PermitEmptyPasswords no/' /etc/ssh/sshd_config",
                    'sudo sshd -t && sudo systemctl restart ssh',
                    "sudo awk -F: '($2 == \"\") {print $1}' /etc/shadow",
                ],
                windows=[
                    'notepad $env:ProgramData\\ssh\\sshd_config',
                ],
            ),
            details=evidence,
            references=["ATT&CK T1021.004 SSH"],
            module="auth",
        ))

    if passwords:
        findings.append(Finding(
            id="AUTH-017",
            title="SSH accepts passwords",
            description=(
                "PasswordAuthentication is yes, so every account on this machine is reachable by "
                "guessing. Keys are not guessable and this is the setting that makes the "
                "difference between the two."
            ),
            severity=Severity.MEDIUM,
            recommendation="Move to keys, then turn password authentication off.",
            steps=[
                'Get your key onto the machine first, and confirm it works, before you turn anything off.',
                'Then set PasswordAuthentication no. Until you do, every account is one weak password away from a login, and the attempts do not stop.',
                'If you cannot move to keys, at least put something in front of the attempts: fail2ban, or a firewall rule that limits who can reach the port at all.',
            ],
            commands=by_platform(
                linux=[
                    'ssh-copy-id user@host',
                    "sudo sed -i 's/^#\\?PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config",
                    'sudo sshd -t && sudo systemctl restart ssh',
                ],
                windows=[
                    'notepad $env:ProgramData\\ssh\\sshd_config',
                    'Restart-Service sshd',
                ],
            ),
            details={**evidence, "pubkeyauthentication": settings.get("pubkeyauthentication", "")},
            references=["ATT&CK T1110 Brute Force", "ATT&CK T1021.004 SSH"],
            module="auth",
        ))

    weak = _weak_algorithms(settings)
    if weak:
        findings.append(Finding(
            id="AUTH-018",
            title="SSH offers obsolete ciphers or MACs",
            description=(
                f"{len(weak)} algorithm(s) in the daemon's configuration are ones modern OpenSSH "
                "does not enable on its own: CBC modes, MD5 or truncated MACs, or SHA-1 key "
                "exchange. They are present because they were written in."
            ),
            severity=Severity.MEDIUM,
            recommendation="Delete the lines that name them and let OpenSSH choose.",
            steps=[
                'These are not the defaults. Something added them, usually to talk to one old client, and they have stayed since.',
                "The best fix is to delete the Ciphers, MACs and KexAlgorithms lines entirely. OpenSSH's own defaults are current and move with the version.",
                'If one old client really does need one of them, add it back with a Match block for that client rather than for everyone.',
            ],
            commands=by_platform(
                linux=[
                    'sudo sshd -T | grep -Ei "^(ciphers|macs|kexalgorithms)"',
                    'sudo grep -Ein "^(Ciphers|MACs|KexAlgorithms)" /etc/ssh/sshd_config',
                    'sudo sshd -t && sudo systemctl restart ssh',
                ],
                windows=[
                    'Select-String -Path $env:ProgramData\\ssh\\sshd_config -Pattern "Ciphers|MACs|KexAlgorithms"',
                ],
            ),
            details={**evidence, "algorithms": weak},
            module="auth",
        ))

    risky = [
        f"{name} {value}: {why}"
        for name, value, why in SSHD_RISKY_SETTINGS
        if settings.get(name, "").lower() == value
    ]
    tries = to_int(settings.get("maxauthtries"), None)
    if tries is not None and tries > 6:
        risky.append(f"maxauthtries {tries}: allows {tries} guesses per connection before it is closed")

    if risky:
        findings.append(Finding(
            id="AUTH-019",
            title="SSH settings that each remove a barrier",
            description=(
                f"{len(risky)} setting(s) are not the way in on their own, and each of them takes "
                "away something that was standing in the way."
            ),
            severity=Severity.LOW,
            recommendation="Read each one below and decide whether anything on this machine needs it.",
            steps=[
                'None of these is an open door. Each is a lock that has been left off, and they matter in combination with something else.',
                'Take them one at a time and ask what on this machine needs the setting. Most of the time the answer is nothing and it was copied in from somewhere.',
                'The evidence below names each setting, its value, and what it gives away.',
            ],
            commands=by_platform(
                linux=[
                    'sudo sshd -T | grep -Ei "hostbased|usepam|userenvironment|x11|gatewayports|maxauthtries"',
                    'sudo sshd -t && sudo systemctl restart ssh',
                ],
                windows=[
                    'Get-Content $env:ProgramData\\ssh\\sshd_config',
                ],
            ),
            details={**evidence, "settings": risky},
            module="auth",
        ))

    if not resolved:
        findings.append(Finding(
            id="AUTH-020",
            title="SSH configuration was read from the file, not from the daemon",
            description=(
                f"The findings above come from {source} rather than from `sshd -T`, which needs "
                "root. Include directives were followed and Match blocks were not read, but the "
                "compiled-in defaults were not filled in, so a setting the file does not mention "
                "was not checked."
            ),
            severity=Severity.INFO,
            recommendation="Re-run elevated to see the configuration the daemon will actually use.",
            steps=[
                'The difference is not academic. PasswordAuthentication defaults to yes, so a file that does not mention it and a file that turns it off read the same from here and behave the opposite way.',
                '`sshd -T` prints the configuration the daemon will use, with the defaults filled in and the includes followed. It needs to read the host keys, which is why it needs root.',
                elevation_hint(),
            ],
            commands=by_platform(
                linux=['sudo sshd -T'],
            ),
            details=evidence,
            module="auth",
        ))
