"""Turning a report into a script somebody reads before running it.

The tool reads and changes nothing, and that stays true here: this writes a
file. What it saves is the copy-and-paste, not the thinking, and the difference
matters enough to be the shape of the output.

Every command comes out commented. Not as a formality — because this tool does
not know which of the commands under a finding is the one that tells you
something and which is the one that restarts your ssh daemon from the session
you are connected over. Some of them carry a placeholder that has to be filled
in first. Deciding that is the work, and a script that had already decided it
would be a script somebody runs without reading.
"""

from __future__ import annotations

from .compare import SEVERITY_RANK
from .i18n import t

RULE = "# " + "-" * 74

# The shell each platform's commands were written for. The report says which
# machine it came from, and the commands in it were chosen for that machine at
# audit time, so the script follows the report rather than the machine writing it.
SHELLS = {
    "posix": {
        "extension": ".sh",
        "header": "#!/usr/bin/env bash",
        "comment": "#",
        "preamble": ("set -o errexit", "set -o nounset", "set -o pipefail"),
    },
    "powershell": {
        "extension": ".ps1",
        "header": "#Requires -Version 5.1",
        "comment": "#",
        "preamble": ("$ErrorActionPreference = 'Stop'",),
    },
}


def shell_for(report: dict) -> str:
    return "powershell" if "windows" in str(report.get("os", "")).lower() else "posix"


def _wrap(text: str, width: int = 74) -> list[str]:
    """Prose as comment lines, broken on words rather than mid-sentence."""
    words = str(text).split()
    lines: list[str] = []
    current = ""
    for word in words:
        if current and len(current) + len(word) + 1 > width:
            lines.append(current)
            current = word
        else:
            current = f"{current} {word}".strip()
    if current:
        lines.append(current)
    return lines or [""]


def _block(finding: dict, comment: str) -> list[str]:
    severity = str(finding.get("severity", "")).upper()
    lines = [
        RULE,
        f"{comment} {severity}  {finding.get('id', '')}  {t(str(finding.get('title', '')))}",
        RULE,
    ]

    for line in _wrap(t(str(finding.get("description", "")))):
        lines.append(f"{comment} {line}")

    recommendation = t(str(finding.get("recommendation", "")))
    if recommendation:
        lines.append(comment)
        for index, line in enumerate(_wrap(f"{t('fix')}: {recommendation}")):
            lines.append(f"{comment} {line}")

    steps = finding.get("steps") or []
    if steps:
        lines.append(comment)
    for number, step in enumerate(steps, start=1):
        wrapped = _wrap(t(str(step)), width=70)
        lines.append(f"{comment}   {number}. {wrapped[0]}")
        lines.extend(f"{comment}      {line}" for line in wrapped[1:])

    references = finding.get("references") or []
    if references:
        lines.append(comment)
        for line in _wrap(f"{t('see also:')} {' · '.join(references)}"):
            lines.append(f"{comment} {line}")

    commands = finding.get("commands") or []
    lines.append(comment)
    if commands:
        # Commented, and the reason is in the header rather than repeated here.
        lines.extend(f"{comment} {command}" for command in commands)
    else:
        lines.append(f"{comment} {t('There is nothing to run for this one. Read the steps above.')}")

    lines.append("")
    return lines


def generate_script(report: dict, findings: list[dict], shell: str | None = None) -> str:
    """A remediation script: every finding, every command, all of it inert."""
    kind = SHELLS[shell or shell_for(report)]
    comment = kind["comment"]

    lines = [kind["header"], comment]
    for line in _wrap(t("Remediation notes for {machine}, written from a SysAudit report of {date}.")
                      .replace("{machine}", str(report.get("hostname", "")))
                      .replace("{date}", str(report.get("audit_date", "")))):
        lines.append(f"{comment} {line}")

    lines.append(comment)
    for line in _wrap(t(
        "NOTHING IN THIS FILE RUNS. Every command below is commented out, and it is commented out "
        "for a reason rather than as a formality: this tool does not know which command under a "
        "finding tells you something and which one restarts the ssh daemon you are connected "
        "over. Some of them have a placeholder that has to be filled in first."
    )):
        lines.append(f"{comment} {line}")

    lines.append(comment)
    for line in _wrap(t(
        "Read a block, decide, uncomment what you want, and run it yourself. Deciding is the work; "
        "what this file saves you is the typing."
    )):
        lines.append(f"{comment} {line}")

    lines.append(comment)
    for line in _wrap(t("{count} finding(s), worst first. Accepted findings are not here.")
                      .replace("{count}", str(len(findings)))):
        lines.append(f"{comment} {line}")

    lines += ["", *kind["preamble"], ""]

    for finding in findings:
        lines.extend(_block(finding, comment))

    return "\n".join(lines) + "\n"


def selected_findings(report: dict, severity: str | None = None,
                      modules: list[str] | None = None) -> list[dict]:
    """The findings a script should carry, worst first.

    Informational findings are left out: they are inventories and context, and
    the commands under them are there to help you look rather than to change
    anything. Accepted findings are left out too, because somebody already
    decided about those and a script is not the place to reopen it.
    """
    ceiling = SEVERITY_RANK.get(str(severity).lower()) if severity else None
    wanted = set(modules or [])

    chosen = []
    for finding in report.get("findings") or []:
        if finding.get("accepted"):
            continue
        rank = SEVERITY_RANK.get(str(finding.get("severity", "")), 99)
        if rank >= SEVERITY_RANK["info"]:
            continue
        if ceiling is not None and rank > ceiling:
            continue
        if wanted and str(finding.get("module", "")) not in wanted:
            continue
        chosen.append(finding)

    chosen.sort(key=lambda f: (SEVERITY_RANK.get(str(f.get("severity", "")), 99),
                               str(f.get("id", ""))))
    return chosen
