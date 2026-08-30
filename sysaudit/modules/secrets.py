"""Credentials lying around, and who can read them.

The rest of the tool asks whether a door is open. This asks what is sitting
behind it: an ssh key with no passphrase, a cloud credentials file the whole
machine can read, a token in a dotfile, a password typed on a command line two
months ago and still in the history. None of it is a way in on its own, and all
of it is what a way in is for.

It reports where a secret is and what kind of secret it is. It never reports
what the secret is. No value read out of any file reaches the report, the JSON
or the terminal: only paths, kinds, permissions, line numbers and counts. A
report that quoted the key it had found would be a more dangerous file than the
one it was warning about, and this is a file people email to each other.
"""

from __future__ import annotations

import asyncio
import base64
import os
import re
import stat
from pathlib import Path

from ..host import (
    IS_WINDOWS,
    by_platform,
    elevation_hint,
    ps_string_arrays,
    user_homes,
    weak_acl_entries,
)
from ..models import Finding, Severity

# What the `sysaudit modules` catalogue prints for this module.
SUMMARY = "private keys, cloud credentials, tokens in dotfiles and in history"
PRIVILEGE = "partly"

# Files that hold a credential by design. The third column is what makes the
# finding readable: "~/.aws/credentials exists" says nothing to somebody who
# does not already know what that file is.
CREDENTIAL_FILES = (
    (".aws/credentials", "AWS access keys, long-lived and not tied to a session"),
    (".config/gcloud/credentials.db", "Google Cloud refresh tokens"),
    (".config/gcloud/application_default_credentials.json", "Google Cloud application default credentials"),
    (".azure/accessTokens.json", "Azure access tokens"),
    (".kube/config", "Kubernetes cluster credentials, often for more than one cluster"),
    (".docker/config.json", "container registry logins, stored base64 rather than encrypted"),
    (".npmrc", "npm registry tokens"),
    (".pypirc", "PyPI upload credentials"),
    (".config/gh/hosts.yml", "GitHub CLI tokens"),
    (".netrc", "hostnames and passwords in plain text, by design"),
    ("_netrc", "hostnames and passwords in plain text, by design"),
    (".git-credentials", "git remote passwords and tokens in plain text, by design"),
    (".my.cnf", "a MySQL password"),
    (".pgpass", "PostgreSQL passwords"),
    (".s3cfg", "S3 access keys"),
    (".config/rclone/rclone.conf", "credentials for every remote rclone knows about"),
    (".config/hub", "GitHub tokens"),
    (".terraformrc", "Terraform Cloud tokens"),
    (".config/borg/keys", "Borg backup repository keys"),
)

PRIVATE_KEY_HEADERS = (
    b"-----BEGIN OPENSSH PRIVATE KEY-----",
    b"-----BEGIN RSA PRIVATE KEY-----",
    b"-----BEGIN DSA PRIVATE KEY-----",
    b"-----BEGIN EC PRIVATE KEY-----",
    b"-----BEGIN PRIVATE KEY-----",
    b"-----BEGIN ENCRYPTED PRIVATE KEY-----",
)

OPENSSH_MAGIC = b"openssh-key-v1\x00"

SECRET_FILENAMES = (".env", "credentials.json", "service-account.json", "serviceaccount.json")
SECRET_PREFIXES = (".env.",)
SECRET_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".ovpn")

# Directories that are somebody else's files rather than this machine's, and
# that are large enough to turn a walk into the slowest part of the audit. A
# key inside node_modules came with a package and is a different problem.
SKIP_DIRECTORIES = {
    "node_modules", ".git", ".hg", ".svn", "venv", ".venv", "env", "__pycache__",
    "site-packages", ".cache", ".tox", ".nox", "target", "dist", "build", ".next",
    ".gradle", ".m2", ".cargo", ".rustup", ".nvm", "vendor", "Library", "AppData",
    ".local", "snap", ".steam", "go",
}

MAX_WALK_DEPTH = 4
MAX_WALK_DIRECTORIES = 4000

# Each entry is (what kind of thing this is, the pattern). The pattern decides
# whether a line matched; nothing about the line itself is ever kept.
HISTORY_PATTERNS = (
    ("an AWS access key id", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("a GitHub token", re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}")),
    ("a Slack token", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}")),
    ("a private key pasted into the shell", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    # A bare -p is mkdir and docker and find long before it is a password, so
    # the short form only counts after a command that actually takes one that
    # way, and only when the value is jammed against the flag as those want it.
    ("a password on the command line", re.compile(
        r"--(?:password|passwd|pass|token|api-key|secret)[= ]\s*\S{3,}"
        r"|\b(?:mysql|mysqldump|mysqladmin|redis-cli|sshpass|smbclient)\b[^\n]*?\s-p\S{3,}", re.I)),
    # PASSWORD=$SOMETHING and PASSWORD="$SOMETHING" are the habit this finding
    # is asking for, so they are excluded rather than reported.
    ("a secret assigned to a variable", re.compile(
        # The keyword has to be allowed inside a longer name rather than
        # bounded by \b, because underscores are word characters and the real
        # one is AWS_SECRET_ACCESS_KEY rather than "secret".
        r"[A-Za-z0-9_.-]*(?:password|passwd|secret|token|api[_-]?key|access[_-]?key)[A-Za-z0-9_.-]*"
        r"\s*=\s*(?![\"']?\$)[\"']?[^\s\"';|&]{4,}", re.I)),
    # Any scheme, not just http: a database connection string with the password
    # in it is the common one, and it ends up in the history far more often.
    ("credentials in a URL",
     re.compile(r"\b[a-z][a-z0-9+.-]*://(?!\$)[^\s/:@$]+:(?!\$)[^\s/@$]+@", re.I)),
    # -u "$USER:$PASS" is the habit worth having, so a value that is a
    # variable is not the thing being reported.
    ("a curl login", re.compile(r"curl\b[^\n]*\s-u\s+[\"']?(?!\$)[^\s:$]+:(?!\$)[^\s\"']+")),
)

HISTORY_NAMES = (
    ".bash_history", ".zsh_history", ".sh_history", ".history",
    ".python_history", ".mysql_history", ".psql_history", ".node_repl_history",
    # Where PowerShell keeps it, which is nowhere near the others. Without this
    # the history scan finds nothing at all on a Windows machine, and finding
    # nothing would read as a machine where nobody has ever typed a password.
    "AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt",
)

# Group or other, read bit only. The write bits are the other module's question.
OTHERS_READ = stat.S_IRGRP | stat.S_IROTH


async def run(findings: list[Finding]) -> None:
    loop = asyncio.get_event_loop()
    await asyncio.gather(
        loop.run_in_executor(None, _check_private_keys, findings),
        loop.run_in_executor(None, _check_credential_files, findings),
        loop.run_in_executor(None, _check_history_contents, findings),
        loop.run_in_executor(None, _check_loose_secrets, findings),
        loop.run_in_executor(None, _check_coverage, findings),
    )


def _check_coverage(findings: list[Finding]) -> None:
    """Whose home directories this run was actually able to look inside.

    Every check in this module walks home directories, and without root a
    process can walk exactly one of them. Reporting nothing found on a machine
    with six accounts, five of which were never opened, is the answer this
    tool refuses to give elsewhere.
    """
    homes = user_homes()
    unreadable = []
    for home in homes:
        try:
            next(iter(home.iterdir()), None)
        except (PermissionError, OSError):
            unreadable.append(str(home))

    if not unreadable:
        return

    findings.append(Finding(
        id="SEC-008",
        title="Some home directories could not be read",
        description=(
            f"{len(unreadable)} of the {len(homes)} home directories on this machine were not "
            "readable, so the keys, credentials and history in them were not looked at. What "
            "this module found covers the rest."
        ),
        severity=Severity.INFO,
        recommendation="Re-run elevated if you want the whole machine rather than one account.",
        steps=[
            'A process can read one home directory without privileges: its own. Everything this module says is therefore about that one unless it was run elevated.',
            'On a shared machine, or one with service accounts that hold deploy keys, the accounts that were skipped are usually the ones worth looking at.',
            elevation_hint(),
        ],
        details={"unreadable": unreadable[:20], "homes": len(homes)},
        module="secrets",
    ))


# -- reading as little as possible ------------------------------------------


def _openssh_cipher(body: bytes) -> str:
    """The cipher name out of an OpenSSH private key's base64 body.

    A key with no passphrase names its cipher "none", and that name is the
    first thing in the blob, so a hundred bytes of the body is enough and the
    key material itself is never read.
    """
    try:
        raw = base64.b64decode(body + b"=" * (-len(body) % 4))
    except Exception:
        return ""

    if not raw.startswith(OPENSSH_MAGIC):
        return ""

    rest = raw[len(OPENSSH_MAGIC):]
    if len(rest) < 4:
        return ""

    length = int.from_bytes(rest[:4], "big")
    if not 0 < length <= 32 or len(rest) < 4 + length:
        return ""
    return rest[4:4 + length].decode("ascii", errors="replace")


def key_encryption(path: Path) -> str | None:
    """"encrypted", "none", or None when the file is not a private key at all.

    Three formats and three ways of asking. PKCS#8 says it in its own header.
    A traditional PEM key carries a Proc-Type line when it is encrypted and
    nothing when it is not. The OpenSSH format says nothing in text either way:
    the cipher name is inside the base64, which is why there is a decoder above.
    """
    try:
        with path.open("rb") as handle:
            head = handle.read(4096)
    except (OSError, PermissionError):
        return None

    if not any(header in head for header in PRIVATE_KEY_HEADERS):
        return None

    if b"-----BEGIN ENCRYPTED PRIVATE KEY-----" in head:
        return "encrypted"
    if b"Proc-Type:" in head and b"ENCRYPTED" in head:
        return "encrypted"

    marker = b"-----BEGIN OPENSSH PRIVATE KEY-----"
    if marker in head:
        body = head.split(marker, 1)[1].split(b"-----END", 1)[0]
        cipher = _openssh_cipher(b"".join(body.split())[:160])
        if not cipher:
            return None
        return "none" if cipher == "none" else "encrypted"

    return "none"


def _mode(path: Path) -> int | None:
    try:
        return stat.S_IMODE(path.stat().st_mode)
    except (OSError, PermissionError):
        return None


def _readable_by_others(path: Path) -> bool:
    """Whether anybody but the owner can read this. Always False on Windows.

    Windows has no mode bits, and the equivalent question is asked once for
    every path at the end, through the ACLs.
    """
    if IS_WINDOWS:
        return False
    mode = _mode(path)
    return bool(mode is not None and mode & OTHERS_READ)


def _windows_readable_by_anyone(paths: list[Path]) -> set[str]:
    """Which of these paths hand read access to every user on the machine.

    In batches, because the paths come out of a walk over home directories and
    there can be hundreds of them. All of them in one PowerShell call would be
    one command line over the length Windows accepts, which comes back empty
    and reads as though nothing were readable.
    """
    if not IS_WINDOWS or not paths:
        return set()

    readable: set[str] = set()
    for array in ps_string_arrays(str(p) for p in paths):
        rows = weak_acl_entries(array, "Read|Modify|FullControl")
        readable.update(str(row.get("Path", "")) for row in rows if row.get("Path"))
    return readable


# -- private keys -----------------------------------------------------------


def _check_private_keys(findings: list[Finding]) -> None:
    unencrypted: list[dict] = []
    exposed: list[dict] = []

    candidates: list[Path] = []
    for home in user_homes():
        ssh_dir = home / ".ssh"
        try:
            candidates.extend(p for p in ssh_dir.iterdir() if p.is_file())
        except (OSError, PermissionError):
            continue

    keys = []
    for path in candidates:
        state = key_encryption(path)
        if state is None:
            continue
        keys.append(path)
        entry = {"path": str(path), "mode": _format_mode(_mode(path))}
        if state == "none":
            unencrypted.append(entry)

    world_readable = _windows_readable_by_anyone(keys)
    for path in keys:
        if _readable_by_others(path) or str(path) in world_readable:
            exposed.append({"path": str(path), "mode": _format_mode(_mode(path))})

    if unencrypted:
        # A key that is also readable by other people is not a decision about
        # convenience any more, it is a key those people have.
        overlapping = {entry["path"] for entry in unencrypted} & {entry["path"] for entry in exposed}
        findings.append(Finding(
            id="SEC-001",
            title="SSH private keys with no passphrase",
            description=(
                f"{len(unencrypted)} private key(s) are stored unencrypted, so the file is the "
                "whole secret. Anyone who ends up with a copy can use it, with nothing else to "
                "get past."
                + (f" {len(overlapping)} of them can also be read by other accounts on this machine."
                   if overlapping else "")
            ),
            severity=Severity.HIGH if overlapping else Severity.MEDIUM,
            recommendation="Add a passphrase. It takes one command and does not change the key.",
            steps=[
                'ssh-keygen -p adds a passphrase to a key that is already there. It does not generate a new key, so nothing you have already authorised stops working.',
                'The usual objection is having to type it. ssh-agent is the answer: type it once per session rather than once per connection, which is what an unencrypted key was buying.',
                'A passphrase protects the file, not the session. If you believe a copy of the key has already left this machine, change the key rather than the passphrase.',
                'The report names the files. It does not contain any of them, and neither should anything you paste this into.',
            ],
            commands=by_platform(
                linux=[
                    'ssh-keygen -p -f ~/.ssh/id_ed25519',
                    'ssh-add ~/.ssh/id_ed25519',
                    'chmod 600 ~/.ssh/id_*',
                ],
                windows=[
                    'ssh-keygen -p -f $env:USERPROFILE\\.ssh\\id_ed25519',
                    'Get-Service ssh-agent | Set-Service -StartupType Automatic',
                ],
            ),
            details={"keys": unencrypted},
            references=["ATT&CK T1552.004 Private Keys"],
            module="secrets",
        ))

    if exposed:
        findings.append(Finding(
            id="SEC-002",
            title="Private keys readable by other accounts",
            description=(
                f"{len(exposed)} private key file(s) can be read by somebody other than their "
                "owner. ssh itself refuses to use a key with permissions this loose, which means "
                "either it is not being used or something is overriding that."
            ),
            severity=Severity.HIGH,
            recommendation="chmod 600, and work out how they got that way.",
            steps=[
                'ssh refuses to use a private key that is group or world readable, and says so, so a key in this state is either unused or being read by something that does not check.',
                'The usual cause is a copy: restored from a backup, extracted from an archive, or written by a script with a permissive umask. Whatever did it will do it again.',
                'Fix the directory as well as the files. A ~/.ssh anyone can list is most of the way to a ~/.ssh anyone can read.',
            ],
            commands=by_platform(
                linux=[
                    'chmod 700 ~/.ssh && chmod 600 ~/.ssh/id_*',
                    'ls -la ~/.ssh',
                ],
                windows=[
                    'icacls $env:USERPROFILE\\.ssh\\id_ed25519',
                    'icacls $env:USERPROFILE\\.ssh\\id_ed25519 /inheritance:r /grant:r "$env:USERNAME:(R,W)"',
                ],
            ),
            details={"keys": exposed},
            references=["ATT&CK T1552.004 Private Keys"],
            module="secrets",
        ))


def _format_mode(mode: int | None) -> str:
    return "" if mode is None else format(mode, "04o")


# -- credential files -------------------------------------------------------


def _check_credential_files(findings: list[Finding]) -> None:
    found: list[dict] = []
    for home in user_homes():
        for relative, what in CREDENTIAL_FILES:
            path = home / relative
            try:
                if not path.exists():
                    continue
            except (OSError, PermissionError):
                continue
            found.append({"path": str(path), "holds": what, "mode": _format_mode(_mode(path))})

    if not found:
        return

    world_readable = _windows_readable_by_anyone([Path(entry["path"]) for entry in found])
    exposed = [
        entry for entry in found
        if _readable_by_others(Path(entry["path"])) or entry["path"] in world_readable
    ]

    if exposed:
        findings.append(Finding(
            id="SEC-003",
            title="Credential files readable by every account on this machine",
            description=(
                f"{len(exposed)} file(s) that exist to hold a credential can be read by somebody "
                "other than their owner. Each one is a working login to something that is not "
                "this machine."
            ),
            severity=Severity.HIGH,
            recommendation="chmod 600 each of them, then rotate what was in them.",
            steps=[
                'Fixing the permission stops the next person reading it. It does nothing about anybody who already has, and you cannot tell from here whether anybody did.',
                'So the order is: tighten the file, then rotate the credential. On a shared machine, or one with an account you do not fully trust, treat the rotation as the real work.',
                'Look at what created each file. A deployment script running with umask 022 will put the permission straight back.',
            ],
            commands=by_platform(
                linux=[
                    'chmod 600 ~/.aws/credentials ~/.kube/config ~/.netrc',
                    'ls -la ~/.aws ~/.kube ~/.config/gcloud',
                ],
                windows=[
                    'icacls $env:USERPROFILE\\.aws\\credentials',
                    'icacls $env:USERPROFILE\\.aws\\credentials /inheritance:r /grant:r "$env:USERNAME:(R,W)"',
                ],
            ),
            details={"files": exposed},
            references=["ATT&CK T1552.001 Credentials In Files"],
            module="secrets",
        ))

    findings.append(Finding(
        id="SEC-004",
        title="Credential files on this machine",
        description=(
            f"{len(found)} file(s) here hold a credential for something else: cloud accounts, "
            "clusters, registries, repositories. This is the list of what leaves with the machine."
        ),
        severity=Severity.INFO,
        recommendation="Worth knowing rather than worth fixing. It is the blast radius, written down.",
        steps=[
            'Nothing here is wrong. The point of the list is that it answers, in advance, the question people ask after a laptop is stolen: what else did they get.',
            'Read it and ask which of these still need to exist. A cloud credentials file from a project that ended two years ago is the cheapest thing on the list to remove.',
            'Long-lived keys are the ones worth replacing with something that expires. Most of these files have a short-lived equivalent now, and the file exists because the long-lived way was the way when it was set up.',
        ],
        details={"count": len(found), "files": found},
        references=["ATT&CK T1552.001 Credentials In Files"],
        module="secrets",
    ))


# -- shell history ----------------------------------------------------------


def _check_history_contents(findings: list[Finding]) -> None:
    """Whether a secret was typed on a command line and written down.

    files.py checks whether the history files exist and who can read them. This
    reads them, and reports which line matched and what kind of thing it looks
    like. The line itself is never kept, because the whole reason this is a
    finding is that the value should not be written down twice.
    """
    hits: list[dict] = []

    for home in user_homes():
        for name in HISTORY_NAMES:
            path = home / name
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except (OSError, PermissionError, UnicodeError):
                continue

            for number, line in enumerate(text.splitlines(), start=1):
                if len(line) > 4096:
                    continue
                for kind, pattern in HISTORY_PATTERNS:
                    if pattern.search(line):
                        hits.append({"path": str(path), "line": number, "looks_like": kind})
                        break

    if not hits:
        return

    files_hit = sorted({hit["path"] for hit in hits})
    findings.append(Finding(
        id="SEC-005",
        title="Secrets typed on a command line and kept in the history",
        description=(
            f"{len(hits)} line(s) across {len(files_hit)} history file(s) look like a credential "
            "was typed as an argument. The history file records it, and the line numbers are "
            "below; the values are not, and are not anywhere in this report."
        ),
        severity=Severity.MEDIUM,
        recommendation="Rotate what was typed, then stop typing it. The history file is the smaller half.",
        steps=[
            'Read the lines the numbers point at, on the machine, and confirm what they are. The match is a shape rather than a fact: --password-file and --password are the same shape.',
            'For anything real, rotate it. A password in a history file has also been in the process list, where every user on the machine could read it while the command ran, and quite possibly in a log.',
            'Then remove the lines. In bash, deleting from ~/.bash_history is not enough while the shell is running, because it rewrites the file on exit; history -d, then history -w.',
            'A leading space keeps a command out of the history when HISTCONTROL includes ignorespace, which is the habit worth having for the next one.',
        ],
        commands=by_platform(
            linux=[
                'history | less                     # find the line',
                'history -d <number> && history -w',
                "echo 'export HISTCONTROL=ignorespace:erasedups' >> ~/.bashrc",
            ],
            windows=[
                'notepad $env:APPDATA\\Microsoft\\Windows\\PowerShell\\PSReadLine\\ConsoleHost_history.txt',
                'Set-PSReadLineOption -HistorySaveStyle SaveNothing',
            ],
        ),
        details={"count": len(hits), "files": files_hit, "matches": hits[:30]},
        references=["ATT&CK T1552.003 Bash History"],
        module="secrets",
    ))


# -- loose files ------------------------------------------------------------


def _looks_like_a_secret(name: str) -> bool:
    lowered = name.lower()
    if lowered in SECRET_FILENAMES:
        return True
    if any(lowered.startswith(prefix) for prefix in SECRET_PREFIXES):
        # .env.example and .env.sample are the file that tells you which
        # variables to set, and they are checked into every repository.
        return not lowered.endswith((".example", ".sample", ".template", ".dist"))
    return lowered.endswith(SECRET_SUFFIXES)


def walk_for_secrets(root: Path, budget: int = MAX_WALK_DIRECTORIES) -> tuple[list[Path], int]:
    """Secret-shaped files under root, and how much budget was left.

    Depth and directory count are both bounded, because this runs over a home
    directory and a home directory can contain anything. A budget of zero on
    the way out means the walk stopped early, and the caller says so rather
    than reporting a partial answer as a complete one.
    """
    found: list[Path] = []
    root = Path(root)
    base_depth = len(root.parts)

    for current, directories, filenames in os.walk(root, onerror=lambda _: None):
        if budget <= 0:
            return found, 0
        budget -= 1

        here = Path(current)
        if len(here.parts) - base_depth >= MAX_WALK_DEPTH:
            directories[:] = []
        else:
            directories[:] = [d for d in directories if d not in SKIP_DIRECTORIES and not d.startswith(".env")]

        for name in filenames:
            if _looks_like_a_secret(name):
                found.append(here / name)

    return found, budget


def _check_loose_secrets(findings: list[Finding]) -> None:
    candidates: list[Path] = []
    incomplete: list[str] = []

    budget = MAX_WALK_DIRECTORIES
    for home in user_homes():
        found, budget = walk_for_secrets(home, budget)
        candidates.extend(found)
        if budget <= 0:
            incomplete.append(str(home))
            break

    world_readable = _windows_readable_by_anyone(candidates)
    exposed = [
        {"path": str(path), "mode": _format_mode(_mode(path))}
        for path in candidates
        if _readable_by_others(path) or str(path) in world_readable
    ]

    if exposed:
        findings.append(Finding(
            id="SEC-006",
            title="Secret-shaped files readable by other accounts",
            description=(
                f"{len(exposed)} file(s) whose name says they hold a secret — an environment "
                "file, a certificate key, a service account — can be read by somebody other than "
                "their owner."
            ),
            severity=Severity.HIGH,
            recommendation="Tighten the permissions, then check whether the contents are still valid.",
            steps=[
                'The name is the evidence here, not the contents: nothing opened these files and nothing read what is in them. Some will turn out to be empty or to be examples.',
                'For the ones that are real, the permission is the quick fix and the credential inside is the slow one.',
                'A .env file in a project directory usually got its permissions from git checkout and the umask at the time, which means every other checkout on this machine has them too.',
            ],
            commands=by_platform(
                linux=[
                    'chmod 600 <file>',
                    "find ~ -maxdepth 4 -name '.env' -perm /044 -ls 2>/dev/null",
                ],
                windows=[
                    'icacls <file>',
                    'icacls <file> /inheritance:r /grant:r "$env:USERNAME:(R,W)"',
                ],
            ),
            details={"files": exposed[:40], "count": len(exposed)},
            references=["ATT&CK T1552.001 Credentials In Files"],
            module="secrets",
        ))

    if incomplete:
        findings.append(Finding(
            id="SEC-007",
            title="The search for loose secrets did not finish",
            description=(
                f"The walk stopped after {MAX_WALK_DIRECTORIES} directories, in {', '.join(incomplete)}. "
                "Whatever is past that point was not looked at."
            ),
            severity=Severity.INFO,
            recommendation="Run the search by hand over the part that matters, where nothing is counting.",
            steps=[
                'The limit is there because a home directory can contain anything, and a walk over one is otherwise the slowest thing in the audit by a wide margin.',
                'The walk also stops at four levels deep and skips the directories that hold other people\'s files: node_modules, virtualenvs, package caches. A key inside one of those came with a package and is a different problem.',
                'The command below is the same search, unbounded, over whichever directory you actually care about.',
            ],
            commands=by_platform(
                linux=[
                    "find ~/projects -name '.env' -o -name '*.pem' -o -name '*.key' 2>/dev/null",
                ],
                windows=[
                    'Get-ChildItem $env:USERPROFILE -Recurse -Include *.pem,*.key,.env -ErrorAction SilentlyContinue',
                ],
            ),
            details={"limit": MAX_WALK_DIRECTORIES, "depth": MAX_WALK_DEPTH, "incomplete": incomplete},
            module="secrets",
        ))
