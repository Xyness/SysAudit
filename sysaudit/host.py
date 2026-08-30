"""Platform detection and the wrappers every module uses to talk to the OS."""

from __future__ import annotations

import json
import os
import platform
import socket
import subprocess
import threading
from pathlib import Path

IS_LINUX = platform.system() == "Linux"
IS_MACOS = platform.system() == "Darwin"
IS_WINDOWS = platform.system() == "Windows"

# Anything else runs, finds almost nothing, and would otherwise come out with a
# flattering score. The engine says so out loud instead.
IS_SUPPORTED = IS_LINUX or IS_MACOS or IS_WINDOWS

# Without this, every PowerShell call flashes a console window on the desktop.
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)

_PS_FLAGS = ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command"]

# PowerShell 5.1 ships with Windows. pwsh is only there if somebody installed it.
_PS_CANDIDATES = ("powershell", "pwsh")
_ps_exe: str | None = None
_ps_resolved = False
_ps_lock = threading.Lock()


def run_command(cmd: list[str], timeout: int = 30) -> str:
    """Run a command and return its stdout, or an empty string if anything went wrong.

    Missing binary, no permission, timeout: all of it comes back as "". Every
    check is expected to cope with an empty answer, which is what makes the same
    code safe to point at three different operating systems.
    """
    return run_command_status(cmd, timeout=timeout)[0]


def run_command_status(cmd: list[str], timeout: int = 30) -> tuple[str, bool]:
    """Stdout, and whether the command actually got to the end.

    run_command flattens every failure into an empty string on purpose. A
    handful of checks need the half it throws away: a `find` that was killed at
    its timeout and a `find` that found nothing both come back empty, and
    reporting the first as the second is a clean result that was never earned.
    """
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            creationflags=_NO_WINDOW,
        )
        return result.stdout.strip(), True
    except (subprocess.TimeoutExpired, OSError):
        return "", False


def _powershell_exe() -> str | None:
    global _ps_exe, _ps_resolved
    with _ps_lock:
        if not _ps_resolved:
            for exe in _PS_CANDIDATES:
                if run_command([exe, *_PS_FLAGS, "$PSVersionTable.PSVersion.Major"], timeout=20):
                    _ps_exe = exe
                    break
            _ps_resolved = True
    return _ps_exe


def powershell(script: str, timeout: int = 30) -> str:
    """Run a PowerShell snippet and return its stdout. Empty string off Windows."""
    if not IS_WINDOWS:
        return ""

    exe = _powershell_exe()
    if not exe:
        return ""

    preamble = (
        "$ProgressPreference='SilentlyContinue';"
        "$ErrorActionPreference='SilentlyContinue';"
        "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;"
    )
    return run_command([exe, *_PS_FLAGS, preamble + script], timeout=timeout)


def powershell_json(expression: str, timeout: int = 30, depth: int = 3) -> list[dict]:
    """Run a PowerShell expression and hand back its output as a list of dicts.

    Everything Windows-side goes through JSON rather than through the text a
    command prints, because that text is translated: `netsh` says "State ON" on
    an English machine and "Etat ACTIVE" on a French one, and a check that
    greps for "ON" quietly reports the wrong thing on half the planet. Booleans
    and numbers in JSON say the same thing in every locale.

    -InputObject rather than a pipe, because ConvertTo-Json unrolls a
    single-element pipeline into a bare object instead of a one-item array.
    """
    out = powershell(
        f"ConvertTo-Json -Compress -Depth {depth} -InputObject @({expression})",
        timeout=timeout,
    )
    if not out:
        return []

    try:
        data = json.loads(out)
    except ValueError:
        return []

    if isinstance(data, dict):
        return [data]
    if isinstance(data, list):
        return [row for row in data if isinstance(row, dict)]
    return []


def registry_value(root: str, subkey: str, name: str):
    """Read a single registry value. None when it isn't there or isn't readable."""
    if not IS_WINDOWS:
        return None

    try:
        import winreg
    except ImportError:
        return None

    roots = {"HKLM": winreg.HKEY_LOCAL_MACHINE, "HKCU": winreg.HKEY_CURRENT_USER}
    if root not in roots:
        return None

    try:
        access = winreg.KEY_READ | winreg.KEY_WOW64_64KEY
        with winreg.OpenKey(roots[root], subkey, 0, access) as key:
            value, _ = winreg.QueryValueEx(key, name)
            return value
    except OSError:
        return None


def registry_values(root: str, subkey: str) -> dict[str, object]:
    """Every value under one registry key. Empty when it isn't there or isn't readable.

    registry_value() answers a question you already know to ask. This is for
    the keys where the interesting part is what somebody added to them, which
    is most of the ways Windows starts something at login.
    """
    if not IS_WINDOWS:
        return {}

    try:
        import winreg
    except ImportError:
        return {}

    roots = {"HKLM": winreg.HKEY_LOCAL_MACHINE, "HKCU": winreg.HKEY_CURRENT_USER}
    if root not in roots:
        return {}

    values: dict[str, object] = {}
    try:
        access = winreg.KEY_READ | winreg.KEY_WOW64_64KEY
        with winreg.OpenKey(roots[root], subkey, 0, access) as key:
            count = winreg.QueryInfoKey(key)[1]
            for index in range(count):
                try:
                    name, value, _ = winreg.EnumValue(key, index)
                except OSError:
                    continue
                values[name] = value
    except OSError:
        return {}

    return values


# By SID, because all three of these are translated on a Windows installed in
# another language and a check looking for the string "Everyone" finds nothing
# on a French machine.
WEAK_PRINCIPALS = {
    "S-1-1-0": "Everyone",
    "S-1-5-32-545": "BUILTIN\\Users",
    "S-1-5-11": "Authenticated Users",
}


# CreateProcess takes a command line of at most 32767 characters and the whole
# PowerShell script travels in one. Everything else built here is a fixed size;
# a list of paths written into the script rather than produced by it is the one
# thing that grows with the machine, so it is split to leave room for the rest.
PS_ARRAY_BUDGET = 8000


def ps_string_array(values) -> str:
    """A PowerShell array literal. Single quotes are doubled, as PowerShell wants."""
    escaped = ",".join("'" + str(v).replace("'", "''") + "'" for v in values)
    return "@(" + escaped + ")"


def ps_string_arrays(values, budget: int = PS_ARRAY_BUDGET) -> list[str]:
    """The same, split into as many literals as the command line can carry.

    One array holding every path is the shortest code and the longest command
    line, and a command line over the limit does not fail in a way anybody
    sees: the call comes back empty, and empty reads as "no path was readable
    by anyone", which is a pass that was never earned.
    """
    arrays: list[str] = []
    batch: list[str] = []
    length = 0

    for value in values:
        item = "'" + str(value).replace("'", "''") + "'"
        # +1 for the comma that will join it to the one before.
        if batch and length + len(item) + 1 > budget:
            arrays.append("@(" + ",".join(batch) + ")")
            batch, length = [], 0
        batch.append(item)
        length += len(item) + 1

    if batch:
        arrays.append("@(" + ",".join(batch) + ")")
    return arrays


def weak_acl_entries(path_source: str, rights: str, timeout: int = 90) -> list[dict]:
    """Paths out of `path_source` whose ACL hands `rights` to every user on the box.

    The rules are read as SIDs rather than as names, which skips the lookup that
    throws on an account that no longer exists.
    """
    sids = ",".join(f"'{sid}'" for sid in WEAK_PRINCIPALS)
    rows = powershell_json(
        path_source + " | ForEach-Object { $p = $_; (Get-Acl -LiteralPath $p)."
        "GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier]) | "
        "Where-Object { $_.AccessControlType -eq 'Allow' -and "
        "$_.FileSystemRights -match '" + rights + "' -and "
        "@(" + sids + ") -contains $_.IdentityReference.Value } | "
        "ForEach-Object { [pscustomobject]@{ Path = $p; Identity = $_.IdentityReference.Value; "
        "Rights = $_.FileSystemRights.ToString() } } }",
        timeout=timeout,
    )

    for row in rows:
        row["Identity"] = WEAK_PRINCIPALS.get(str(row.get("Identity", "")), row.get("Identity", ""))
    return rows


def user_homes() -> list[Path]:
    """Every home directory belonging to somebody who logs in.

    /etc/passwd rather than a listing of /home, because a machine with real
    users on it routinely has homes somewhere else and root's is not under
    /home on any of them. Filtered by uid, because the daemon accounts in the
    same file list /bin and /dev as their home and nobody has ever logged into
    one of those.
    """
    homes: list[Path] = []

    if IS_WINDOWS:
        root = system_drive() / "Users"
        try:
            return [p for p in root.iterdir() if p.is_dir()] if root.is_dir() else []
        except (PermissionError, OSError):
            return []

    try:
        for line in Path("/etc/passwd").read_text(errors="replace").splitlines():
            parts = line.split(":")
            if len(parts) < 6 or not parts[5].startswith("/"):
                continue
            uid = to_int(parts[2], -1)
            # root, and then the range every distribution hands to people. 65534
            # is nobody, which is in that range and is not a person.
            if uid != 0 and not (1000 <= uid < 65534):
                continue
            home = Path(parts[5])
            if home not in homes and str(home) not in ("/", "/nonexistent"):
                homes.append(home)
    except (OSError, UnicodeError):
        for base in (Path("/home"), Path("/Users")):
            try:
                homes.extend(p for p in base.iterdir() if p.is_dir())
            except (PermissionError, OSError):
                pass

    return [home for home in homes if home.is_dir()]


def system_drive() -> Path:
    """The root of the Windows system drive, as a path this platform can join to."""
    return Path(os.environ.get("SystemDrive", "C:") + os.sep)


def is_admin() -> bool:
    """Whether this process can actually read the privileged parts of the machine."""
    if IS_WINDOWS:
        try:
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except (AttributeError, OSError):
            return False

    return hasattr(os, "geteuid") and os.geteuid() == 0


def hostname() -> str:
    """The machine name with its accents intact.

    Windows answers gethostname() in the ANSI code page, which turns a machine
    called PC-Frédéric into mojibake or into a decode error depending on the
    byte. The environment holds the same name in Unicode.
    """
    if IS_WINDOWS:
        name = os.environ.get("COMPUTERNAME", "").strip()
        if name:
            return name

    try:
        name = socket.gethostname()
    except (OSError, UnicodeError):
        name = ""

    # A bad decode leaves unpaired surrogates behind, and no encoder accepts
    # those, so the report would fail on the way out.
    name = name.encode("utf-8", errors="replace").decode("utf-8")
    return name or platform.node() or "unknown"


def elevation_hint() -> str:
    """How to re-run with enough privileges, in the words of the host platform."""
    if IS_WINDOWS:
        return "Re-run from an elevated PowerShell (Run as administrator)."
    return "Re-run with sudo."


def to_int(value, default: int | None = None) -> int | None:
    """Coerce a value that came back from JSON into an int, or the default."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def to_bool(value) -> bool | None:
    """Coerce a value that came back from JSON into a bool, None if it can't be read."""
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in ("true", "1", "yes", "enabled", "on"):
            return True
        if lowered in ("false", "0", "no", "disabled", "off"):
            return False
    return None


def by_platform(linux=None, macos=None, windows=None) -> list[str]:
    """Pick the list written for the machine this is running on.

    Remediation is not portable: the fix for a world-writable file is chmod on
    one system and icacls on another, and half an answer is worse than none.
    """
    if IS_WINDOWS:
        chosen = windows
    elif IS_MACOS:
        chosen = linux if macos is None else macos
    else:
        chosen = linux
    return list(chosen or [])
