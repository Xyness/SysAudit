"""Everything that starts on its own, and everything that loads into
processes that did not ask for it."""


import os
import plistlib
from pathlib import Path, PureWindowsPath


from ...host import (
    IS_MACOS,
    IS_WINDOWS,
    by_platform,
    registry_value,
    registry_values,
    to_int,
    user_homes,
)
from ...models import Finding, Severity
from .jobs import SUSPICIOUS_CRON_COMMANDS, SUSPICIOUS_TASK_COMMANDS, _suspicious_entries

# Nothing legitimate starts itself from one of these. Program Files and the
# rest of AppData are deliberately not on the list: half the desktop software
# on Windows autostarts out of AppData\Local\Programs, and flagging all of it
# would bury the one entry that matters under forty that do not.
# Written with forward slashes and matched against a path whose separators have
# been normalised, so that one list covers all three platforms. /users/public/
# rather than /public/, because a web root called public is not a temporary
# directory and there are a lot of those.
TEMPORARY_LOCATIONS = (
    "/tmp/", "/var/tmp/", "/dev/shm/",
    "/temp/", "/windows/temp/", "/downloads/", "/users/public/",
)


MACOS_LAUNCH_DIRS = ("/Library/LaunchAgents", "/Library/LaunchDaemons")


WINDOWS_RUN_KEYS = (
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
    ("HKLM", r"SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Run"),
    ("HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
    ("HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"),
)


# Both of these run before the desktop does, as whoever just logged in, every
# time. Windows ships one value in each and there is no ordinary reason for a
# second.
WINLOGON_KEY = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"


WINLOGON_EXPECTED = (("Shell", "explorer.exe"), ("Userinit", "userinit.exe"))


APPINIT_KEY = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows"


def _desktop_exec(path: Path) -> str:
    """The Exec line out of a .desktop file."""
    try:
        for line in path.read_text(errors="replace").splitlines():
            if line.strip().lower().startswith("exec="):
                return line.split("=", 1)[1].strip()
    except (OSError, UnicodeError):
        pass
    return ""


def _unit_exec(path: Path) -> str:
    try:
        for line in path.read_text(errors="replace").splitlines():
            if line.strip().lower().startswith("execstart="):
                return line.split("=", 1)[1].strip()
    except (OSError, UnicodeError):
        pass
    return ""


def _plist_command(path: Path) -> str:
    """What a launchd job runs.

    plistlib rather than a text search because half of these are binary plists,
    where the strings are there but the file is not text and grepping it finds
    nothing.
    """
    try:
        with path.open("rb") as handle:
            data = plistlib.load(handle)
    except Exception:
        return ""

    if not isinstance(data, dict):
        return ""

    arguments = data.get("ProgramArguments")
    if isinstance(arguments, list) and arguments:
        return " ".join(str(item) for item in arguments)
    return str(data.get("Program") or "")


def _files_in(directory: Path, pattern: str = "*") -> list[Path]:
    try:
        return sorted(p for p in directory.glob(pattern) if p.is_file())
    except (PermissionError, OSError):
        return []


def _windows_startup_folders() -> list[Path]:
    folders = []
    common = os.environ.get("ProgramData")
    if common:
        folders.append(Path(common) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "StartUp")
    for home in user_homes():
        folders.append(home / "AppData" / "Roaming" / "Microsoft" / "Windows"
                       / "Start Menu" / "Programs" / "Startup")
    return [f for f in folders if f.is_dir()]


def _autostart_entries() -> list[dict]:
    """Everything that runs itself at login or at boot, cron and tasks aside."""
    entries: list[dict] = []

    if IS_WINDOWS:
        for root, subkey in WINDOWS_RUN_KEYS:
            for name, value in registry_values(root, subkey).items():
                entries.append({"source": f"{root}\\{subkey}", "name": name, "command": str(value)})
        for folder in _windows_startup_folders():
            for item in _files_in(folder):
                entries.append({"source": str(folder), "name": item.name, "command": str(item)})
        return entries

    if IS_MACOS:
        directories = [Path(d) for d in MACOS_LAUNCH_DIRS]
        directories += [home / "Library" / "LaunchAgents" for home in user_homes()]
        for directory in directories:
            for plist in _files_in(directory, "*.plist"):
                command = _plist_command(plist)
                if command:
                    entries.append({"source": str(directory), "name": plist.name, "command": command})
        return entries

    directories = [Path("/etc/xdg/autostart")]
    directories += [home / ".config" / "autostart" for home in user_homes()]
    for directory in directories:
        for desktop in _files_in(directory, "*.desktop"):
            command = _desktop_exec(desktop)
            if command:
                entries.append({"source": str(directory), "name": desktop.name, "command": command})

    # User units, which systemctl --system never lists and which run as that
    # user at every login without needing root to install.
    for home in user_homes():
        unit_dir = home / ".config" / "systemd" / "user"
        for unit in _files_in(unit_dir, "*.service"):
            command = _unit_exec(unit)
            if command:
                entries.append({"source": str(unit_dir), "name": unit.name, "command": command})

    rc_local = Path("/etc/rc.local")
    try:
        for line in rc_local.read_text(errors="replace").splitlines():
            stripped = line.strip()
            if stripped and not stripped.startswith("#") and not stripped.startswith("exit "):
                entries.append({"source": str(rc_local), "name": "rc.local", "command": stripped})
    except (OSError, UnicodeError):
        pass

    return entries


def _from_temporary_location(entries: list[dict]) -> list[dict]:
    return [
        entry for entry in entries
        if any(marker in entry["command"].lower().replace("\\", "/") for marker in TEMPORARY_LOCATIONS)
    ]


def _check_autostart(findings: list[Finding]) -> None:
    entries = _autostart_entries()
    if not entries:
        return

    temporary = _from_temporary_location(entries)
    if temporary:
        findings.append(Finding(
            id="SYS-017",
            title="Something starts itself from a temporary directory",
            description=(
                f"{len(temporary)} autostart entry(ies) run a program out of a temporary or "
                "download directory. Software that was installed does not live there."
            ),
            severity=Severity.HIGH,
            recommendation="Find out what put it there before you remove it.",
            steps=[
                'Nothing that was installed runs itself out of /tmp or out of a Downloads folder. Software that lives there is either something a person ran by hand once, or something that wants to be deleted on the next reboot and started again before it is.',
                'Read the whole command in the evidence below, not just the path, and work out what it does.',
                'Removing the entry stops it starting. It does not remove whatever put the entry there, which is the part worth finding.',
            ],
            commands=by_platform(
                linux=[
                    'ls -la ~/.config/autostart /etc/xdg/autostart',
                    'systemctl --user list-unit-files --state=enabled',
                    'ls -la /tmp /var/tmp /dev/shm',
                ],
                macos=[
                    'ls -la ~/Library/LaunchAgents /Library/LaunchAgents /Library/LaunchDaemons',
                    'launchctl list',
                ],
                windows=[
                    'Get-ItemProperty "HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"',
                    'Get-ItemProperty "HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"',
                    'Get-ChildItem "$env:APPDATA\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"',
                ],
            ),
            details={"entries": temporary[:20]},
            references=["ATT&CK T1547 Boot or Logon Autostart Execution"],
            module="system",
        ))

    markers = SUSPICIOUS_TASK_COMMANDS if IS_WINDOWS else SUSPICIOUS_CRON_COMMANDS
    suspicious = _suspicious_entries(
        [f"{entry['source']}: {entry['name']}: {entry['command']}" for entry in entries],
        markers,
    )
    # Anything already reported for where it runs from is not reported twice.
    already = {entry["command"] for entry in temporary}
    suspicious = [line for line in suspicious if not any(cmd in line for cmd in already)]

    if suspicious:
        findings.append(Finding(
            id="SYS-018",
            title="Autostart entry with a suspicious command line",
            description=(
                f"{len(suspicious)} autostart entry(ies) name something that shows up far more "
                "often in malware than in ordinary software."
            ),
            severity=Severity.HIGH,
            recommendation="Read each command in full and account for it.",
            steps=[
                'The match is on one word in the command line. Read the whole line before deciding anything: the same word is in legitimate software too.',
                'If you cannot account for the entry, it starts every time this machine does, as whoever it is filed under.',
                'Where the entry is matters as much as what it says. One under a user rather than under the system needs no privileges to install, which is why it is the common one.',
            ],
            commands=by_platform(
                linux=[
                    'cat ~/.config/autostart/*.desktop',
                    'systemctl --user cat <unit>',
                ],
                macos=[
                    'plutil -p ~/Library/LaunchAgents/<name>.plist',
                ],
                windows=[
                    'Get-ItemProperty "HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run" | Format-List',
                ],
            ),
            details={"entries": suspicious[:20]},
            references=["ATT&CK T1547 Boot or Logon Autostart Execution"],
            module="system",
        ))

    findings.append(Finding(
        id="SYS-016",
        title="Autostart inventory",
        description=(
            f"{len(entries)} thing(s) start on their own at boot or at login, outside cron and "
            "the task scheduler."
        ),
        severity=Severity.INFO,
        recommendation="Worth reading through once. Most of it is ordinary and the point is knowing which part.",
        steps=[
            'This is the list cron and the task scheduler do not cover: desktop autostart entries, launch agents, user services, registry run keys and startup folders.',
            'It is the shortest list on the machine that says what runs without anybody asking, which is why it is worth reading once even though most of it is ordinary.',
        ],
        details={"count": len(entries), "entries": entries[:40]},
        references=["ATT&CK T1547 Boot or Logon Autostart Execution"],
        module="system",
    ))


def _winlogon_deviations() -> list[str]:
    deviations = []
    for name, expected in WINLOGON_EXPECTED:
        value = registry_value("HKLM", WINLOGON_KEY, name)
        if value is None:
            continue
        for part in str(value).split(","):
            part = part.strip()
            # PureWindowsPath rather than Path, so the backslashes are separators
            # wherever this runs. The Windows checks are exercised on the Linux
            # runner, and there a Path never splits one.
            if part and PureWindowsPath(part).name.lower() != expected:
                deviations.append(f"{name}: {part}")
    return deviations


def _check_injected_code(findings: list[Finding]) -> None:
    """Whether anything has arranged to be loaded into other people's processes.

    There is a legitimate use for every one of these and it is rare, and there
    is an illegitimate use for every one of them and it is the classic. The
    finding is that something is here at all, because on almost every machine
    nothing is.
    """
    injected: list[str] = []

    if IS_WINDOWS:
        load_appinit = to_int(registry_value("HKLM", APPINIT_KEY, "LoadAppInit_DLLs"), 0)
        appinit = str(registry_value("HKLM", APPINIT_KEY, "AppInit_DLLs") or "").strip()
        if appinit and load_appinit:
            injected.append(f"AppInit_DLLs: {appinit}")
        injected.extend(_winlogon_deviations())
    else:
        preload = Path("/etc/ld.so.preload")
        try:
            for line in preload.read_text(errors="replace").splitlines():
                stripped = line.strip()
                if stripped and not stripped.startswith("#"):
                    injected.append(f"/etc/ld.so.preload: {stripped}")
        except (OSError, UnicodeError):
            pass

    if not injected:
        return

    findings.append(Finding(
        id="SYS-019",
        title="A library is loaded into every process on this machine",
        description=(
            f"{len(injected)} entry(ies) arrange for code to be loaded into processes that did "
            "not ask for it. Almost every machine has none of these."
        ),
        severity=Severity.HIGH,
        recommendation="Identify what each one is. If you cannot, treat this machine as compromised.",
        steps=by_platform(
            linux=[
                '/etc/ld.so.preload names libraries the dynamic linker loads into every program that starts, before the program\'s own code runs. A library there can rewrite what ls, ps and netstat report.',
                'It has legitimate uses and they are rare, and it is one of the oldest ways a rootkit hides. The file being present at all is the finding; which of the two it is depends on the library, and you need to know.',
                'Work out which package owns each library named below. One that no package owns, on a machine where nobody remembers adding it, is the answer.',
                'A machine where this turns out to be hostile cannot be cleaned by deleting the file, because whatever wrote it is still there and the tools you would use to look are the ones being lied to.',
            ],
            windows=[
                'AppInit_DLLs loads a library into every process that links user32.dll. Winlogon\'s Shell and Userinit run before the desktop does, as the user logging in.',
                'Windows ships one value in each of those and there is no ordinary reason for a second one. Modern Windows ignores AppInit_DLLs when Secure Boot is on, which is one more reason to check whether Secure Boot is on.',
                'Identify each entry below. If you cannot account for one, treat the machine as compromised rather than editing the value and moving on.',
            ],
        ),
        commands=by_platform(
            linux=[
                'cat /etc/ld.so.preload',
                'dpkg -S <library>          # Debian and Ubuntu',
                'rpm -qf <library>          # RHEL and Fedora',
            ],
            windows=[
                'Get-ItemProperty "HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows" | Select-Object AppInit_DLLs, LoadAppInit_DLLs',
                'Get-ItemProperty "HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon" | Select-Object Shell, Userinit',
            ],
        ),
        details={"entries": injected},
        references=[
            "ATT&CK T1574.006 Dynamic Linker Hijacking",
            "ATT&CK T1546.008 Accessibility Features",
        ],
        module="system",
    ))
