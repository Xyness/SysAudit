"""Terminal rendering. Everything the tool prints goes through here."""

from __future__ import annotations

import os
import sys

from rich.box import ASCII, ROUNDED, SIMPLE
from rich.console import Console
from rich.live import Live
from rich.padding import Padding
from rich.panel import Panel
from rich.spinner import Spinner
from rich.table import Table
from rich.text import Text

from . import __author__, __version__
from .host import IS_WINDOWS
from .i18n import plural, t, translate_finding
from .models import AuditReport, ModuleRun, Severity

WORDMARK = """█▀▀ █ █ █▀▀ ▄▀█ █ █ █▀▄ █ ▀█▀
▄██ ▀▄▀ ▄██ █▀█ █▄█ █▄▀ █  █ """

ACCENT = "bright_cyan"

SEVERITY_STYLE = {
    "critical": "bold red",
    "high": "dark_orange",
    "medium": "yellow",
    "low": "cyan",
    "info": "bright_black",
}

# The score runs the other way round from the severities: 100 is a machine
# nothing was found on, so the band is read off the score and not off the worst
# finding.
BANDS = (
    (80, "LOW RISK", "green"),
    (60, "MEDIUM RISK", "yellow"),
    (40, "HIGH RISK", "dark_orange"),
    (0, "CRITICAL RISK", "bold red"),
)

# The band and the severities are the two places the terminal prints a word
# that is not a finding's own, so they go through the catalogue like the rest.

STATUS_MARK = {False: ("+", "green"), True: ("!", "red")}

PRIVILEGE_NOTE = {"most": "most checks", "partly": "some checks"}


def _encodes(glyphs: str) -> bool:
    """Whether this console can print these characters at all.

    An older Windows console is still cp850 or cp1252, where the blocks and the
    box drawing come out as question marks or as nothing. UTF-8 is the default
    when there is no encoding to ask, which is what a pipe looks like.
    """
    encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
    try:
        glyphs.encode(encoding)
        return True
    except (UnicodeEncodeError, LookupError):
        return False


FANCY = _encodes("█░▀▄─╭")

BAR_FULL = "█" if FANCY else "#"
BAR_EMPTY = "░" if FANCY else "."
PANEL_BOX = ROUNDED if FANCY else ASCII
LINE_BOX = SIMPLE if FANCY else ASCII
SPINNER = "dots" if FANCY else "line"


def build_console(plain: bool = False) -> Console:
    """One console for the process. NO_COLOR and pipes are honoured."""
    return Console(
        no_color=plain or bool(os.environ.get("NO_COLOR")),
        highlight=False,
    )


def band(score: int) -> tuple[str, str]:
    for floor, label, style in BANDS:
        if score >= floor:
            return t(label), style
    return t(BANDS[-1][1]), BANDS[-1][2]


def wordmark(console: Console) -> None:
    """Clear the screen and draw the banner, on a real terminal only."""
    if not console.is_terminal:
        return

    console.clear()
    console.print()
    if FANCY:
        console.print(Text(WORDMARK, style=ACCENT))
    else:
        console.print(Text("SysAudit", style=f"bold {ACCENT}"))
    console.print(Text(f"  {t('machine security audit')}  v{__version__}", style="bright_black"))

    byline = Text(f"  {t('developed by')} ", style="bright_black")
    byline.append(__author__, style=ACCENT)
    console.print(byline)
    console.print()


def config_line(config) -> Text | None:
    """What a config file is doing to this run, if one is.

    A score that a file moved and did not say so is worse than no score, so
    this is printed before the audit rather than explained after it.
    """
    if config is None:
        return None

    parts = []
    if config.path:
        parts.append(str(config.path))
    if config.profile != "default":
        parts.append(f"{t('profile')} {config.profile}")
    if config.accepted:
        word = t("acceptances") if len(config.accepted) != 1 else t("acceptance")
        parts.append(f"{len(config.accepted)} {word}")
    if config.severity:
        parts.append(f"{len(config.severity)} {t('relevelled')}")
    if config.ignore_paths:
        word = t("ignored paths") if len(config.ignore_paths) != 1 else t("ignored path")
        parts.append(f"{len(config.ignore_paths)} {word}")

    if not parts:
        return None
    return Text(t("config:") + " " + ", ".join(parts), style="bright_black")


def preamble(console: Console, supported: bool, privileged: bool, config=None) -> None:
    """What the reader needs before the score rather than after it."""
    line = config_line(config)
    if line is not None:
        console.print(line)
        console.print()

    if not supported:
        console.print(Text(t(
            "this platform is not one of the three that are audited: almost every check "
            "has nothing to look at, and the score will not mean anything"
        ), style="yellow"))
        console.print()
        return

    if not privileged:
        who = "administrator" if IS_WINDOWS else "root"
        console.print(Text(t(
            "running without {}: the checks that need it are skipped, and they say so "
            "rather than passing"
        ).replace("{}", who), style="bright_black"))
        console.print()


def _detail(run: ModuleRun) -> str:
    if run.error:
        return run.error
    if not run.finding_count:
        return t("nothing found")
    plural = t("findings") if run.finding_count != 1 else t("finding")
    return f"{run.finding_count} {plural}"


# -- live progress ---------------------------------------------------------


class LiveProgress:
    """Draws the module table while the audit runs."""

    def __init__(self, console: Console):
        self.console = console
        self.rows: dict[str, ModuleRun | None] = {}
        self.spinners: dict[str, Spinner] = {}
        self.live: Live | None = None

    def audit_started(self, hostname: str, os_name: str) -> None:
        machine = Text(hostname, style=f"bold {ACCENT}")
        machine.append(f"  {os_name}", style="bright_black")
        self.console.print(Text(t("auditing") + " ", style="bright_black") + machine)
        self.console.print()
        if self.console.is_terminal:
            self.live = Live(self._render(), console=self.console, refresh_per_second=10)
            self.live.start()

    def module_started(self, name: str) -> None:
        self.rows[name] = None
        self.spinners[name] = Spinner(SPINNER, style=ACCENT)
        self._refresh()

    def module_finished(self, run: ModuleRun) -> None:
        self.rows[run.name] = run
        self._refresh()

    def audit_finished(self, report: AuditReport) -> None:
        if self.live:
            self.live.update(self._render())
            self.live.stop()
            self.live = None
        self.console.print()

    def _refresh(self) -> None:
        if self.live:
            self.live.update(self._render())

    def _render(self) -> Table:
        table = Table.grid(padding=(0, 2))
        table.add_column(width=3)
        table.add_column(min_width=8)
        table.add_column(justify="right", width=6)
        table.add_column(style="bright_black")

        for name, run in self.rows.items():
            if run is None:
                table.add_row(self.spinners[name], Text(name, style="white"), "", "")
                continue
            symbol, style = STATUS_MARK[run.failed]
            table.add_row(
                Text(symbol, style=style),
                Text(name, style="bright_black"),
                Text(f"{run.duration_seconds:.1f}s", style="bright_black"),
                Text(_detail(run), style="red" if run.error else "bright_black"),
            )
        return table


class PlainProgress:
    """One line per event, for pipes, logs and CI."""

    def __init__(self, console: Console):
        self.console = console

    def audit_started(self, hostname: str, os_name: str) -> None:
        self.console.print(f"[*] {t('machine')} {hostname} ({os_name})")

    def module_started(self, name: str) -> None:
        self.console.print(f"[*] {name} {t('started')}")

    def module_finished(self, run: ModuleRun) -> None:
        state = t("failed") if run.failed else t("ok")
        self.console.print(
            f"[*] {run.name} {state} {t('in')} {run.duration_seconds:.1f}s, {_detail(run)}"
        )

    def audit_finished(self, report: AuditReport) -> None:
        self.console.print(f"[*] {t('done in')} {report.duration_seconds:.1f}s")
        self.console.print()


# -- report ----------------------------------------------------------------


def score_bar(score: int, width: int = 18) -> Text:
    label, style = band(score)
    filled = round(width * score / 100)
    bar = Text(BAR_FULL * filled, style=style)
    bar.append(BAR_EMPTY * (width - filled), style="bright_black")
    bar.append(f"  {score} / 100  ", style="white")
    bar.append(label, style=style)
    return bar


def summary_panel(report: AuditReport, output: str | None = None) -> Panel:
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="bright_black", width=8)
    grid.add_column()

    grid.add_row(t("machine"), Text(report.hostname, style=f"bold {ACCENT}"))
    grid.add_row(t("system"), Text(report.os, style="white"))
    grid.add_row(t("score"), score_bar(report.score))

    counts = report.count_by_severity()
    tally = Text()
    for level in ("critical", "high", "medium", "low"):
        if counts.get(level):
            tally.append(f"{counts[level]} {plural(level, counts[level])}  ",
                         style=SEVERITY_STYLE[level])
    if not tally.plain.strip():
        tally = Text(t("nothing to fix") + "  ", style="green")

    # info is counted separately because it is context rather than something to
    # do, and it is the one count that is there even on a clean machine.
    context = sum(1 for f in report.findings if f.severity is Severity.INFO and not f.accepted)
    if context:
        tally.append(f"{context} {plural('info', context)}", style=SEVERITY_STYLE["info"])
    grid.add_row(t("findings"), tally)

    accepted = report.accepted_findings()
    if accepted:
        grid.add_row(t("accepted"), Text(
            t("{} not counted, listed below with the reason").replace("{}", str(len(accepted))),
            style="bright_black",
        ))

    grid.add_row(t("run"), Text(f"{report.audit_date}   {report.duration_seconds:.1f}s",
                                style="bright_black"))
    if output:
        grid.add_row(t("report"), Text(output, style="white"))

    return Panel(grid, title=Text("SYSAUDIT", style=f"bold {ACCENT}"), title_align="left",
                 border_style="bright_black", box=PANEL_BOX, padding=(0, 1), expand=False)


def findings_table(report: AuditReport, details: bool = False) -> Table:
    table = Table(box=None, show_header=False, padding=(0, 1), expand=False)
    table.add_column(width=9)
    table.add_column(width=11, style="bright_black")
    # Wide enough for the longest module name, so the column that says where a
    # finding came from does not answer with an ellipsis.
    table.add_column(width=10, style="bright_black")
    table.add_column(overflow="fold")

    for original in report.sorted_findings():
        # Translated here rather than in the model, because the model is what
        # the JSON is written from and the JSON stays English.
        finding = translate_finding(original)
        style = SEVERITY_STYLE[finding.severity.value]
        title = Text(
            finding.title,
            style="bright_black" if finding.severity is Severity.INFO else "white",
        )
        if finding.accepted:
            # Dimmed rather than dropped: an accepted finding is still true, it
            # has only stopped moving the number at the top.
            style = "bright_black"
            title.stylize("bright_black")
            title.append("  " + t("accepted"), style="bright_black")
        table.add_row(
            Text(t(finding.severity.value).upper(), style=style),
            finding.id,
            finding.module,
            title,
        )

        if not details:
            continue

        body = Text()
        for line in finding.description.splitlines():
            body.append(f"{line}\n", style="bright_black")
        if finding.accepted:
            reason = finding.accepted_reason or t("no reason given")
            body.append(f"{t('accepted until')} {finding.accepted_until}: {reason}\n",
                        style="bright_black")
        if finding.recommendation:
            body.append(f"{t('fix')}: {finding.recommendation}\n", style="green")
        for command in finding.commands:
            body.append(f"$ {command}\n", style=ACCENT)
        if body.plain:
            # Padding rather than two spaces in the string, so a line long enough
            # to wrap keeps the indent on the way round.
            table.add_row("", "", "", Padding(body, (0, 0, 0, 2)))

    return table


def module_table(report: AuditReport) -> Table:
    table = Table(box=LINE_BOX, show_header=True, header_style="bright_black", padding=(0, 1))
    table.add_column(t("module"), style="white")
    table.add_column(t("status"))
    table.add_column(t("time"), justify="right", style="bright_black")
    table.add_column(t("findings"), justify="right", style="bright_black")
    table.add_column(t("score"), justify="right")
    table.add_column(t("note"), style="bright_black", overflow="fold")

    for run in report.modules:
        symbol, style = STATUS_MARK[run.failed]
        # Two rows have no score to show. cve findings are filed under system,
        # so cve has no line of its own in the breakdown; and a module that
        # stopped early scores 100 for the checks it never got to, which reads
        # as a clean module. Both get a dash.
        score = None if run.failed else report.score_breakdown.get(run.name)
        table.add_row(
            run.name,
            Text(f"{symbol} {t('failed') if run.failed else t('ok')}", style=style),
            f"{run.duration_seconds:.1f}s",
            str(run.finding_count),
            Text(str(score), style=band(score)[1]) if score is not None
            else Text("-", style="bright_black"),
            run.error or "",
        )
    return table


def report_view(console: Console, report: AuditReport, output: str | None = None,
                details: bool = False) -> None:
    console.print(summary_panel(report, output))
    console.print()

    if report.findings:
        console.print(findings_table(report, details=details))
        console.print()

    if report.modules:
        console.print(module_table(report))


def module_catalogue(console: Console, registry: dict) -> None:
    who = t("administrator") if IS_WINDOWS else t("root")

    table = Table(box=LINE_BOX, header_style="bright_black", padding=(0, 1))
    table.add_column(t("module"), style=ACCENT)
    table.add_column(t("needs"))
    table.add_column(t("what it looks at"), style="white", overflow="fold")

    for name, module in registry.items():
        privilege = getattr(module, "PRIVILEGE", "")
        if privilege == "network":
            needs = Text(t("network"), style="yellow")
        elif privilege in PRIVILEGE_NOTE:
            needs = Text(f"{t(PRIVILEGE_NOTE[privilege])} {t('need')} {who}", style="bright_black")
        else:
            needs = Text("", style="bright_black")
        table.add_row(name, needs, t(getattr(module, "SUMMARY", "")))

    console.print(table)
    console.print(Text(t(
        "cve runs with the rest unless you pass --no-cve, and it is most of the runtime"
    ), style="bright_black"))


# -- comparison ------------------------------------------------------------


DELTA_MARK = {
    "fixed": ("-", "green"),
    "new": ("+", "red"),
    "changed": ("~", "yellow"),
}


def score_delta(delta: int) -> Text:
    if delta > 0:
        return Text(f"+{delta}", style="green")
    if delta < 0:
        return Text(str(delta), style="red")
    return Text("+0", style="bright_black")


def diff_panel(diff) -> Panel:
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="bright_black", width=8)
    grid.add_column()

    for label, side in (("before", diff.before), ("after", diff.after)):
        line = Text(str(side.get("hostname", "")), style=f"bold {ACCENT}")
        line.append(f"  {side.get('audit_date', '')}", style="bright_black")
        grid.add_row(t(label), line)

    movement = score_bar(int(diff.after.get("score", 0)))
    movement.append("   ")
    movement.append_text(score_delta(diff.score_delta))
    movement.append(f" {t('from')} {diff.before.get('score', 0)}", style="bright_black")
    grid.add_row(t("score"), movement)

    tally = Text()
    for bucket in ("fixed", "new", "changed"):
        count = len(getattr(diff, bucket))
        if count:
            tally.append(f"{count} {plural(bucket, count)}  ", style=DELTA_MARK[bucket][1])
    if not tally.plain.strip():
        tally = Text(t("nothing moved") + "  ", style="bright_black")
    tally.append(f"{len(diff.unchanged)} {plural('unchanged', len(diff.unchanged))}",
                 style="bright_black")
    grid.add_row(t("moved"), tally)

    return Panel(grid, title=Text("SYSAUDIT DIFF", style=f"bold {ACCENT}"), title_align="left",
                 border_style="bright_black", box=PANEL_BOX, padding=(0, 1), expand=False)


def diff_table(diff, details: bool = False) -> Table:
    table = Table(box=None, show_header=False, padding=(0, 1), expand=False)
    table.add_column(width=1)
    table.add_column(width=9)
    table.add_column(width=11, style="bright_black")
    table.add_column(overflow="fold")

    for bucket in ("new", "fixed", "changed"):
        for finding in getattr(diff, bucket):
            mark, style = DELTA_MARK[bucket]
            severity = str(finding.get("severity", "info"))
            table.add_row(
                Text(mark, style=style),
                Text(t(severity).upper(), style=SEVERITY_STYLE.get(severity, "bright_black")),
                str(finding.get("id", "")),
                Text(t(str(finding.get("title", ""))),
                     style=style if bucket != "fixed" else "bright_black"),
            )

            if not details:
                continue

            body = Text()
            if bucket == "changed" and finding.get("was_description"):
                body.append(f"{t('was')}  {t(finding['was_description'])}\n", style="bright_black")
                body.append(f"{t('now')}  {t(finding.get('description', ''))}\n", style="white")
            else:
                body.append(f"{t(finding.get('description', ''))}\n", style="bright_black")
            table.add_row("", "", "", Padding(body, (0, 0, 0, 2)))

    return table


def diff_modules_table(diff) -> Table:
    table = Table(box=LINE_BOX, show_header=True, header_style="bright_black", padding=(0, 1))
    table.add_column(t("module"), style="white")
    table.add_column(t("before"), justify="right", style="bright_black")
    table.add_column(t("after"), justify="right")
    table.add_column(t("delta"), justify="right")

    before = diff.before.get("score_breakdown") or {}
    after = diff.after.get("score_breakdown") or {}
    for module, delta in diff.breakdown_delta().items():
        table.add_row(
            module,
            str(before.get(module, "-")),
            Text(str(after.get(module, "-")), style=band(int(after.get(module, 0)))[1]),
            score_delta(delta),
        )
    return table


def diff_view(console: Console, diff, details: bool = False) -> None:
    console.print(diff_panel(diff))
    console.print()

    if not diff.same_machine:
        console.print(Text(t(
            "these two reports are about different machines, so what looks fixed below was "
            "never on the same host as what replaced it"
        ), style="yellow"))
        console.print()

    if diff.incomparable_modules:
        console.print(Text(
            t("not compared:") + " " + ", ".join(diff.incomparable_modules) + ". "
            + t("A module that only ran on one side, or crashed on one side, reports nothing "
                "rather than nothing to report, and its findings would look fixed"),
            style="yellow",
        ))
        console.print()

    if diff.new or diff.fixed or diff.changed:
        console.print(diff_table(diff, details=details))
        console.print()

    if diff.breakdown_delta():
        console.print(diff_modules_table(diff))


def gate_failure(reasons: list[str], output: str | None = None, plain: bool = False) -> None:
    """Why the run did not pass its gate.

    On stderr, because the whole point of --quiet is that stdout carries the
    report or nothing, and a pipeline that has just failed still has to be told
    what failed. The report is named again here for the same reason: whoever
    reads a red build reads this line first.
    """
    console = Console(
        stderr=True,
        no_color=plain or bool(os.environ.get("NO_COLOR")),
        highlight=False,
    )
    console.print(Text(t("gate failed"), style="bold red"))
    for reason in reasons:
        console.print(Text(f"  {t(reason)}", style="red"))
    if output:
        # soft_wrap, so a long path stays one line and stays copy-pasteable
        # instead of being folded across the width of whatever ran the build.
        console.print(Text(f"  {t('the report is still at')} {output}", style="bright_black"),
                      soft_wrap=True)


def baseline_written(console: Console, path, entries, report: dict) -> None:
    """What was just accepted, said plainly enough that it is hard to ignore."""
    counts: dict[str, int] = {}
    by_key = {(str(f.get("id", "")), str(f.get("title", ""))): f for f in report.get("findings") or []}
    for entry in entries:
        severity = str(by_key.get((entry.id, entry.title), {}).get("severity", "info"))
        counts[severity] = counts.get(severity, 0) + 1

    console.print(Text(f"{t('wrote')} {path}", style="white"), soft_wrap=True)

    tally = Text("  ")
    for level in ("critical", "high", "medium", "low"):
        if counts.get(level):
            tally.append(f"{counts[level]} {plural(level, counts[level])}  ",
                         style=SEVERITY_STYLE[level])
    # English has two words here and French has one, so both are spelt out
    # rather than going through plural(), which only knows how to add nothing.
    word = t("entries") if len(entries) != 1 else t("entry")
    tally.append(f"{len(entries)} {word}", style="bright_black")
    console.print(tally)

    console.print()
    console.print(Text("  " + t(
        "every reason in it is empty, and an entry you cannot write a reason for is an "
        "entry that should not be there. Point a run at it with --baseline."
    ), style="bright_black"))

    loud = counts.get("critical", 0) + counts.get("high", 0)
    if loud:
        console.print()
        console.print(Text("  " + t(
            "{} of these are high or critical. Accepting one of those is a decision to "
            "live with it, not a way to make the report quieter."
        ).replace("{}", str(loud)), style="yellow"))


def problem(console: Console, message: str, hint: str = "") -> None:
    """One thing that went wrong, and what the choices were.

    Through Text rather than through a formatted string, because console.print
    reads square brackets as markup and the messages here are full of them: a
    complaint about "[[accepted]] entry 1" arrives on screen as "[] entry 1",
    which names a table that does not exist.
    """
    console.print(Text(message, style="red"), soft_wrap=True)
    if hint:
        console.print(Text(hint, style="bright_black"), soft_wrap=True)


# -- fleet -----------------------------------------------------------------


def fleet_panel(fleet) -> Panel:
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="bright_black", width=9)
    grid.add_column()

    grid.add_row(t("machines"), Text(str(len(fleet.machines)), style=f"bold {ACCENT}"))
    grid.add_row(t("average"), score_bar(fleet.average_score))
    if fleet.machines:
        worst = fleet.machines[0]
        line = score_bar(worst.score)
        line.append(f"   {worst.hostname}", style="white")
        grid.add_row(t("lowest"), line)

    totals = fleet.totals()
    tally = Text()
    for level in ("critical", "high", "medium", "low"):
        if totals.get(level):
            tally.append(f"{totals[level]} {plural(level, totals[level])}  ",
                         style=SEVERITY_STYLE[level])
    if not tally.plain.strip():
        tally = Text(t("nothing to fix"), style="green")
    grid.add_row(t("across"), tally)

    return Panel(grid, title=Text("SYSAUDIT FLEET", style=f"bold {ACCENT}"), title_align="left",
                 border_style="bright_black", box=PANEL_BOX, padding=(0, 1), expand=False)


def fleet_table(fleet) -> Table:
    table = Table(box=LINE_BOX, show_header=True, header_style="bright_black", padding=(0, 1))
    table.add_column(t("machine"), style="white", overflow="fold")
    table.add_column(t("audited"), style="bright_black")
    table.add_column(t("score"), justify="right")
    for level in ("critical", "high", "medium", "low"):
        table.add_column(t(level)[:4], justify="right", style=SEVERITY_STYLE[level])
    table.add_column(t("note"), style="bright_black", overflow="fold")

    for machine in fleet.machines:
        notes = []
        if machine.failed_modules:
            notes.append(f"{t('did not finish:')} {', '.join(machine.failed_modules)}")
        if machine.stale_days > 0 and machine in fleet.stale:
            notes.append(f"{machine.stale_days} {t('days behind the newest')}")

        table.add_row(
            machine.hostname,
            machine.audit_date.split(" ")[0],
            Text(str(machine.score), style=band(machine.score)[1]),
            *[str(machine.counts.get(level, 0) or "") for level in ("critical", "high", "medium", "low")],
            "; ".join(notes),
        )
    return table


def fleet_shared_table(fleet) -> Table:
    table = Table(box=None, show_header=False, padding=(0, 1), expand=False)
    table.add_column(width=9)
    table.add_column(width=11, style="bright_black")
    table.add_column(width=5, justify="right", style="bright_black")
    table.add_column(overflow="fold")

    for entry in fleet.shared_findings():
        severity = entry["severity"]
        table.add_row(
            Text(t(severity).upper(), style=SEVERITY_STYLE.get(severity, "bright_black")),
            entry["id"],
            f"{len(entry['machines'])}x",
            Text(t(entry["title"]), style="white"),
        )
    return table


def fleet_view(console: Console, fleet, details: bool = False) -> None:
    console.print(fleet_panel(fleet))
    console.print()

    for message in fleet.unreadable:
        console.print(Text(t(message), style="red"), soft_wrap=True)
    if fleet.unreadable:
        console.print()

    if fleet.duplicates:
        console.print(Text(
            t("the same machine was reported more than once, and only the newest report of each "
              "was counted:") + " " + ", ".join(fleet.duplicates),
            style="yellow",
        ))
        console.print()

    if not fleet.machines:
        return

    console.print(fleet_table(fleet))

    shared = fleet.shared_findings()
    if shared:
        console.print()
        console.print(Text(
            t("on more than one machine, which is where fixing it once is worth the most:"),
            style="bright_black",
        ))
        console.print(fleet_shared_table(fleet))

    if fleet.failed:
        console.print()
        console.print(Text(
            t("a module that stopped early reported none of what it looks at, so those scores "
              "are optimistic by exactly those checks"),
            style="yellow",
        ))


def script_written(console: Console, path, findings: list[dict]) -> None:
    """What is in the script, and the one thing to remember about it."""
    counts: dict[str, int] = {}
    for finding in findings:
        level = str(finding.get("severity", "info"))
        counts[level] = counts.get(level, 0) + 1

    console.print(Text(f"{t('wrote')} {path}", style="white"), soft_wrap=True)

    tally = Text("  ")
    for level in ("critical", "high", "medium", "low"):
        if counts.get(level):
            tally.append(f"{counts[level]} {plural(level, counts[level])}  ",
                         style=SEVERITY_STYLE[level])
    word = t("findings") if len(findings) != 1 else t("finding")
    tally.append(f"{len(findings)} {word}", style="bright_black")
    console.print(tally)

    console.print()
    console.print(Text("  " + t(
        "Every command in it is commented out, and it stays that way until you read the block "
        "it is in and uncomment what you want. Nothing was run and nothing on this machine "
        "changed."
    ), style="bright_black"))


# -- explain ---------------------------------------------------------------


def explain_view(console: Console, finding_id: str, variants: list) -> None:
    """What one check can say, read out of the check itself.

    More than one thing, often. NET-005 is the firewall check and it has six
    different answers, and they are not the same thing to read, so they are
    printed as what they are rather than merged into a description of the id.
    """
    console.print()
    header = Text(finding_id.upper(), style=f"bold {ACCENT}")
    header.append(f"   {variants[0].module}", style="bright_black")
    word = t("things it can say") if len(variants) != 1 else t("thing it can say")
    header.append(f"   {len(variants)} {word}", style="bright_black")
    console.print(header)
    console.print()

    for variant in variants:
        style = SEVERITY_STYLE.get(variant.severity, "bright_black")
        line = Text(f"  {t(variant.severity).upper():<9}", style=style)
        line.append(t(variant.title), style="white")
        if len(variant.severities) > 1:
            others = ", ".join(t(s) for s in variant.severities[1:])
            line.append(f"   ({t('or')} {others}, {t('depending on what it finds')})",
                        style="bright_black")
        console.print(line)

        if variant.description:
            console.print(Padding(Text(t(variant.description), style="bright_black"), (0, 0, 0, 11)))

        for step in variant.steps:
            console.print(Padding(Text(f"- {t(step)}", style="bright_black"), (0, 0, 0, 11)))

        if variant.commands:
            body = Text()
            for command in variant.commands:
                body.append(f"$ {command}\n", style=ACCENT)
            console.print(Padding(body, (0, 0, 0, 11)))

        if variant.references:
            console.print(Padding(
                Text(t("see also:") + " " + ", ".join(variant.references), style="bright_black"),
                (0, 0, 0, 11),
            ))

        console.print()
