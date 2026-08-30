"""sysaudit.toml: what this machine is allowed to look like.

A score that cannot move is a score nobody reads. Every machine has a finding
on it that is the job rather than a problem — the web server listening on 443,
the build directory everyone writes to — and without somewhere to say so, the
third run is the one where people stop opening the report.

So findings can be accepted. What they cannot do is disappear: an accepted
finding stays in the report with the reason next to it, it stops counting
towards the score and nothing else, and it comes back on its own when the
acceptance runs out. An exception nobody has to renew is an exception nobody
remembers making.
"""

from __future__ import annotations

import fnmatch
import os
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10 has no tomllib
    try:
        import tomli as tomllib
    except ModuleNotFoundError:
        tomllib = None

SEVERITIES = ("critical", "high", "medium", "low", "info")

CONFIG_NAME = "sysaudit.toml"

# How long an acceptance lasts when the file does not say. It is deliberately
# not forever: an exception that never expires is one nobody revisits, and the
# machine it was written for stopped existing two rebuilds ago.
DEFAULT_EXPIRY_DAYS = 90

# A profile is a named set of the same values the file can set by hand. The
# ports are the ones a machine of that shape is expected to answer on, so the
# question the check asks is "is this the job" rather than "is this a port".
# A profile is a named set of the same values the file can set by hand. The
# ports are the ones a machine of that shape is expected to answer on, so the
# question the check asks is "is this the job" rather than "is this a port".
#
# The two counts are there for the same reason. A server on the internet
# legitimately holds hundreds of connections and collects thousands of failed
# ssh logins a week; a laptop doing either is worth a sentence. One threshold
# for both shapes is either deaf on one or shrill on the other.
PROFILES: dict[str, dict] = {
    "default": {
        "expected_ports": [22, 53, 80, 443, 631, 5353],
        "connection_threshold": 50,
        "failed_login_threshold": 50,
    },
    # No ssh and no web server: a laptop answering on 22 is worth a sentence.
    "workstation": {
        "expected_ports": [631, 5353],
        "connection_threshold": 50,
        "failed_login_threshold": 20,
    },
    "server": {
        "expected_ports": [22, 53, 80, 443],
        "connection_threshold": 300,
        "failed_login_threshold": 500,
    },
    # Everything reachable is asked about, including ssh.
    "hardened": {
        "expected_ports": [],
        "connection_threshold": 50,
        "failed_login_threshold": 20,
    },
}


class ConfigError(ValueError):
    """A config file that cannot be used, with a reason a human can act on."""


def _as_date(value) -> date | None:
    """An expiry out of TOML, which may already be a date.

    TOML has a date type, so `expires = 2026-12-31` arrives parsed while
    `expires = "2026-12-31"` arrives as text. Both are accepted, and so is
    "never", because saying it out loud is better than leaving the key out and
    hoping the reader knows what that meant.
    """
    if value is None:
        return None
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    text = str(value).strip().lower()
    if not text or text == "never":
        return None
    try:
        return date.fromisoformat(text)
    except ValueError as exc:
        raise ConfigError(f"expires: {value} is not a YYYY-MM-DD date or 'never'") from exc


def today() -> date:
    return datetime.now(timezone.utc).date()


@dataclass
class Acceptance:
    """One finding somebody has decided to live with."""

    id: str
    title: str = ""
    reason: str = ""
    expires: date | None = None

    def matches(self, finding) -> bool:
        """Whether this entry is about that finding.

        An entry without a title accepts every variant of the check, which is
        what you want for a check that only says one thing. With a title it
        accepts one of them, which is what you want for NET-005, where the
        firewall being off on purpose and the firewall being unreadable are not
        the same decision.
        """
        if getattr(finding, "id", "") != self.id:
            return False
        return not self.title or getattr(finding, "title", "") == self.title

    def expired(self, on: date | None = None) -> bool:
        return self.expires is not None and self.expires < (on or today())

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "title": self.title,
            "reason": self.reason,
            "expires": self.expires.isoformat() if self.expires else "never",
        }


@dataclass
class Config:
    """Everything a config file is allowed to change about a run."""

    path: Path | None = None
    profile: str = "default"
    expected_ports: set[int] = field(default_factory=lambda: set(PROFILES["default"]["expected_ports"]))
    connection_threshold: int = PROFILES["default"]["connection_threshold"]
    failed_login_threshold: int = PROFILES["default"]["failed_login_threshold"]
    ignore_paths: list[str] = field(default_factory=list)
    severity: dict[str, str] = field(default_factory=dict)
    accepted: list[Acceptance] = field(default_factory=list)

    def acceptance_for(self, finding) -> Acceptance | None:
        """The first entry covering this finding, expired or not.

        Expired ones come back too, because the caller has to be able to say
        that an acceptance ran out rather than silently letting the finding
        reappear as though it were new.
        """
        for entry in self.accepted:
            if entry.matches(finding):
                return entry
        return None

    def is_ignored(self, path: str) -> bool:
        """Whether a path is one the file said not to report on.

        Glob patterns, matched against the path as the check found it. A
        pattern with no wildcard also matches everything under it, since
        naming a directory and meaning only the directory itself is not what
        anyone writing /srv/build in a config file has in mind.
        """
        text = str(path)
        for pattern in self.ignore_paths:
            if fnmatch.fnmatch(text, pattern):
                return True
            if not any(ch in pattern for ch in "*?[") and text.startswith(pattern.rstrip("/") + "/"):
                return True
        return False

    def keep_paths(self, paths) -> list[str]:
        return [p for p in paths if not self.is_ignored(p)]


# The active config is a module-level value rather than an argument threaded
# through every check, because the checks are nullary functions handed to an
# executor and the process audits exactly one machine before it exits.
_active = Config()


def active() -> Config:
    return _active


def set_active(config: Config) -> None:
    global _active
    _active = config


def reset() -> None:
    set_active(Config())


def default_paths() -> list[Path]:
    """Where a config file is looked for when nobody said."""
    paths = [Path.cwd() / CONFIG_NAME]

    if os.name == "nt":
        appdata = os.environ.get("APPDATA")
        if appdata:
            paths.append(Path(appdata) / "sysaudit" / "config.toml")
    else:
        base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
        paths.append(Path(base) / "sysaudit" / "config.toml")

    return paths


def discover() -> Path | None:
    for path in default_paths():
        if path.is_file():
            return path
    return None


def _parse(payload: bytes, path: Path) -> dict:
    if tomllib is None:
        raise ConfigError(
            f"{path}: reading a config file needs tomllib, which Python 3.10 does not have. "
            "Install it with: pip install tomli"
        )
    try:
        return tomllib.loads(payload.decode("utf-8"))
    except UnicodeDecodeError as exc:
        raise ConfigError(f"{path}: not UTF-8 ({exc})") from exc
    except Exception as exc:
        raise ConfigError(f"{path}: not valid TOML ({exc})") from exc


def _acceptances(raw, path: Path) -> list[Acceptance]:
    entries = []
    for index, row in enumerate(raw or [], start=1):
        if not isinstance(row, dict):
            raise ConfigError(f"{path}: [[accepted]] entry {index} is not a table")
        finding_id = str(row.get("id", "")).strip()
        if not finding_id:
            raise ConfigError(f"{path}: [[accepted]] entry {index} has no id")
        entries.append(Acceptance(
            id=finding_id,
            title=str(row.get("title", "")).strip(),
            reason=str(row.get("reason", "")).strip(),
            expires=_as_date(row.get("expires")),
        ))
    return entries


def load(path: str | Path, profile: str | None = None) -> Config:
    """Read a config file. Raises ConfigError with something worth reading."""
    path = Path(path)
    try:
        payload = path.read_bytes()
    except OSError as exc:
        raise ConfigError(f"{path}: cannot be read ({exc.strerror or exc})") from exc

    data = _parse(payload, path)
    return from_dict(data, path=path, profile=profile)


def from_dict(data: dict, path: Path | None = None, profile: str | None = None) -> Config:
    """Build a config out of an already-parsed file."""
    chosen = profile or str((data.get("profile") or {}).get("name", "default"))
    if chosen not in PROFILES:
        raise ConfigError(
            f"unknown profile: {chosen}. available: {', '.join(PROFILES)}"
        )

    preset = PROFILES[chosen]
    config = Config(
        path=path,
        profile=chosen,
        expected_ports=set(preset["expected_ports"]),
        connection_threshold=preset["connection_threshold"],
        failed_login_threshold=preset["failed_login_threshold"],
    )

    network = data.get("network") or {}
    if "expected_ports" in network:
        try:
            config.expected_ports = {int(p) for p in network["expected_ports"]}
        except (TypeError, ValueError) as exc:
            raise ConfigError("network.expected_ports must be a list of port numbers") from exc
    config.connection_threshold = _threshold(
        network, "connection_threshold", "network", config.connection_threshold)

    auth = data.get("auth") or {}
    config.failed_login_threshold = _threshold(
        auth, "failed_login_threshold", "auth", config.failed_login_threshold)

    files = data.get("files") or {}
    if "ignore_paths" in files:
        if not isinstance(files["ignore_paths"], list):
            raise ConfigError("files.ignore_paths must be a list of paths or globs")
        config.ignore_paths = [str(p) for p in files["ignore_paths"]]

    overrides = data.get("severity") or {}
    for finding_id, level in overrides.items():
        lowered = str(level).strip().lower()
        if lowered not in SEVERITIES:
            raise ConfigError(
                f"severity.{finding_id}: {level} is not one of {', '.join(SEVERITIES)}"
            )
        config.severity[str(finding_id)] = lowered

    config.accepted = _acceptances(data.get("accepted"), path or Path(CONFIG_NAME))
    return config


def _threshold(section: dict, name: str, table: str, default: int) -> int:
    """One count out of the file, or the profile's, with a readable complaint."""
    if name not in section:
        return default

    value = to_int_or_none(section[name])
    if value is None or value < 0:
        raise ConfigError(f"{table}.{name} must be a count, not {section[name]}")
    return value


def to_int_or_none(value) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def merge_accepted(config: Config, other: Config) -> Config:
    """Fold a second file's acceptances into the first's.

    --baseline names a file that is only acceptances, so that it can be
    regenerated without taking the hand-written half of the config with it.
    """
    config.accepted = list(config.accepted) + list(other.accepted)
    return config


def _toml_string(value: str) -> str:
    """A TOML basic string. Anything a reason might contain survives it."""
    escaped = str(value).replace("\\", "\\\\").replace('"', '\\"')
    escaped = escaped.replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")
    return '"' + escaped + '"'


def default_expiry(days: int = DEFAULT_EXPIRY_DAYS, on: date | None = None) -> date:
    from datetime import timedelta

    return (on or today()) + timedelta(days=days)


def to_toml(entries: list[Acceptance], source: str = "") -> str:
    """Write acceptances out as a config file somebody has to finish.

    The reasons are left empty on purpose. A generated baseline is a list of
    everything that was wrong on the day it was generated, and the work of
    turning that into a list of things somebody decided to live with is the
    work; writing "accepted by sysaudit baseline" into every one of them would
    only hide that it had not been done.
    """
    lines = [
        "# Findings this machine is allowed to have.",
        "#",
        "# Each entry stops one finding counting towards the score. It does not hide it:",
        "# the finding stays in the report with the reason next to it, and it comes back",
        "# on its own once the date below has passed.",
        "#",
        "# The reasons are empty because only you can write them. An entry whose reason",
        "# you cannot fill in is an entry that should not be here.",
    ]
    if source:
        lines.append(f"# Generated from {source}.")
    lines.append("")

    for entry in entries:
        lines.append("[[accepted]]")
        lines.append(f"id = {_toml_string(entry.id)}")
        if entry.title:
            lines.append(f"title = {_toml_string(entry.title)}")
        lines.append(f"reason = {_toml_string(entry.reason)}")
        lines.append(
            f"expires = {entry.expires.isoformat()}" if entry.expires else 'expires = "never"'
        )
        lines.append("")

    return "\n".join(lines)


def acceptances_from_report(
    report: dict,
    reason: str = "",
    expires: date | None = None,
    max_severity: str | None = None,
) -> list[Acceptance]:
    """One acceptance per finding in a report, worst first.

    Informational findings are left out. They are inventories and context, they
    cost nothing in the score, and accepting them would only make the file
    longer than the part of it anybody reads.
    """
    from .compare import SEVERITY_RANK

    ceiling = SEVERITY_RANK.get(str(max_severity).lower()) if max_severity else None

    entries = []
    for finding in report.get("findings") or []:
        severity = str(finding.get("severity", ""))
        rank = SEVERITY_RANK.get(severity, 99)
        if severity == "info" or rank >= SEVERITY_RANK["info"]:
            continue
        if ceiling is not None and rank < ceiling:
            continue
        entries.append(Acceptance(
            id=str(finding.get("id", "")),
            title=str(finding.get("title", "")),
            reason=reason,
            expires=expires,
        ))

    entries.sort(key=lambda e: e.id)
    return entries
