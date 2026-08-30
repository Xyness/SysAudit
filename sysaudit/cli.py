"""Command line interface."""

from __future__ import annotations

import asyncio
import json
import platform
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import typer
from rich.text import Text

from . import __version__, catalogue, config as config_module, i18n, render
from .i18n import t
from .compare import GATE_SEVERITIES, SEVERITY_RANK, ReportError, compare_reports, load_report
from .config import PROFILES, Config, ConfigError
from .fleet import merge_reports
from .engine import ALL_MODULES, CATALOGUE, run_audit
from .gate import EXIT_GATE_FAILED, diff_gate_failures, gate_failures, normalise_severity
from .remediation import SHELLS, generate_script, selected_findings, shell_for
from .host import IS_SUPPORTED, hostname, is_admin
from .models import AuditReport
from .report.generator import generate_html_report
from .report.fleet import generate_fleet_report
from .report.markdown import generate_markdown_report

app = typer.Typer(
    name="sysaudit",
    help="Automated machine security audit tool.",
    add_completion=False,
    no_args_is_help=True,
)


class _Silent:
    """The progress interface with nothing behind it, for --quiet."""

    def audit_started(self, hostname: str, os_name: str) -> None:
        pass

    def module_started(self, name: str) -> None:
        pass

    def module_finished(self, run) -> None:
        pass

    def audit_finished(self, report: AuditReport) -> None:
        pass


def write_report(report: AuditReport, output_path: Path, format: str) -> None:
    """Write the report to disk.

    UTF-8 explicitly, because write_text() otherwise picks the locale encoding:
    a report written as cp1252 while announcing UTF-8 in its own header turns
    every accented hostname and every accented path into a row of question
    marks in the browser.
    """
    if format == "json":
        payload = json.dumps(report.to_dict(), indent=2, default=str, ensure_ascii=False)
    elif format == "md":
        payload = generate_markdown_report(report)
    else:
        payload = generate_html_report(report)

    output_path.write_text(payload, encoding="utf-8", errors="replace")


def _load_language(console, lang: str | None) -> str:
    """Pick the language everything is printed in, before anything is printed.

    "auto" reads it off the machine, which is the default, because a tool that
    speaks the language of the person in front of it without being asked is the
    point of having translated it at all.
    """
    chosen = (lang or "auto").strip().lower()
    if chosen == "auto":
        chosen = i18n.detect()
    elif chosen not in i18n.LANGUAGES:
        # Before load(), so this one speaks whatever the machine asked for
        # rather than the language that could not be honoured.
        i18n.load(i18n.detect())
        render.problem(console, f"{t('unknown language:')} {lang}",
                       f"{t('available:')} auto, {', '.join(i18n.LANGUAGES)}")
        raise typer.Exit(2)

    i18n.load(chosen)
    return chosen


LANGUAGE_HELP = "Language to print in: auto, en, fr"


def _load_config(
    console,
    config_path: str | None,
    baseline_path: str | None,
    profile: str | None,
    no_config: bool,
) -> Config:
    """Work out what the run is allowed to look like, and say so if it cannot."""
    if no_config and (config_path or baseline_path):
        render.problem(console, t("--no-config cannot be combined with --config or --baseline"))
        raise typer.Exit(2)

    try:
        if no_config:
            found = None
        else:
            found = Path(config_path) if config_path else config_module.discover()

        cfg = config_module.load(found, profile=profile) if found \
            else config_module.from_dict({}, profile=profile)

        if baseline_path:
            config_module.merge_accepted(cfg, config_module.load(baseline_path))
    except ConfigError as exc:
        render.problem(console, t(str(exc)))
        raise typer.Exit(2)

    # The modules read the active config rather than being handed one: they are
    # nullary functions running in an executor, and the process audits exactly
    # one machine before it exits.
    config_module.set_active(cfg)
    return cfg


@app.command()
def run(
    output: Optional[str] = typer.Option(None, "--output", "-o", help="Output file path"),
    format: str = typer.Option("html", "--format", "-f", help="Output format: html, md or json"),
    modules: Optional[str] = typer.Option(None, "--modules", "-m", help="Comma-separated list of modules to run"),
    no_cve: bool = typer.Option(False, "--no-cve", help="Skip CVE matching (faster)"),
    details: bool = typer.Option(False, "--details", "-d", help="Print the fix under each finding"),
    plain: bool = typer.Option(False, "--plain", help="No colour, greppable"),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Suppress terminal output"),
    fail_on: Optional[str] = typer.Option(
        None, "--fail-on",
        help="Exit 3 on a finding at this severity or worse: critical, high, medium, low",
    ),
    min_score: Optional[int] = typer.Option(
        None, "--min-score", help="Exit 3 when the score is below this",
    ),
    strict: bool = typer.Option(
        False, "--strict", help="Exit 3 when a module did not finish, whatever the score says",
    ),
    config_path: Optional[str] = typer.Option(
        None, "--config", "-c", help=f"Config file. Defaults to {config_module.CONFIG_NAME} if there is one",
    ),
    baseline_path: Optional[str] = typer.Option(
        None, "--baseline", help="A file of accepted findings, on top of the config",
    ),
    profile: Optional[str] = typer.Option(
        None, "--profile", help=f"What shape of machine this is: {', '.join(PROFILES)}",
    ),
    no_config: bool = typer.Option(
        False, "--no-config", help="Ignore any config file, and audit with the defaults",
    ),
    lang: Optional[str] = typer.Option(None, "--lang", help=LANGUAGE_HELP),
) -> None:
    """Run a security audit on this machine."""
    console = render.build_console(plain=plain)
    _load_language(console, lang)
    cfg = _load_config(console, config_path, baseline_path, profile, no_config)

    threshold = None
    if fail_on:
        threshold = normalise_severity(fail_on)
        if threshold is None:
            render.problem(console, f"{t('unknown severity:')} {fail_on}",
                           f"{t('available:')} {', '.join(GATE_SEVERITIES)}")
            raise typer.Exit(2)

    selected_modules = None
    if modules:
        selected_modules = [m.strip() for m in modules.split(",")]
        invalid = [m for m in selected_modules if m not in ALL_MODULES]
        if invalid:
            render.problem(console, f"{t('unknown module:')} {', '.join(invalid)}",
                           f"{t('available:')} {', '.join(ALL_MODULES)}")
            raise typer.Exit(1)

    if quiet:
        progress = _Silent()
    elif console.is_terminal and not plain:
        progress = render.LiveProgress(console)
    else:
        progress = render.PlainProgress(console)

    if not quiet:
        render.wordmark(console)
        render.preamble(console, IS_SUPPORTED, is_admin(), config=cfg)

    # The machine is named before the audit rather than after it, so a long run
    # says on screen what it is looking at.
    progress.audit_started(hostname(), platform.platform())

    report = asyncio.run(run_audit(
        modules=selected_modules,
        skip_cve=no_cve,
        config=cfg,
        on_module_start=progress.module_started,
        on_module_done=progress.module_finished,
    ))

    progress.audit_finished(report)

    if not output:
        date_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        ext = {"json": "json", "md": "md"}.get(format, "html")
        output = f"sysaudit_report_{date_str}.{ext}"

    output_path = Path(output)
    write_report(report, output_path, format)

    if not quiet:
        render.report_view(console, report, output=str(output_path), details=details)

    # The gate runs last and on purpose: the report is on disk either way, so a
    # failed build still leaves behind the file that says why it failed.
    reasons = gate_failures(report.to_dict(), fail_on=threshold, min_score=min_score, strict=strict)
    if reasons:
        render.gate_failure(reasons, str(output_path), plain=plain)
        raise typer.Exit(EXIT_GATE_FAILED)


@app.command()
def diff(
    before: str = typer.Argument(..., help="The earlier JSON report"),
    after: str = typer.Argument(..., help="The later JSON report"),
    format: str = typer.Option("text", "--format", "-f", help="Output format: text or json"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="Write to a file instead of the terminal"),
    details: bool = typer.Option(False, "--details", "-d", help="Print what each finding says under it"),
    plain: bool = typer.Option(False, "--plain", help="No colour, greppable"),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Suppress terminal output"),
    fail_on: Optional[str] = typer.Option(
        None, "--fail-on",
        help="Exit 3 on a NEW finding at this severity or worse: critical, high, medium, low",
    ),
    lang: Optional[str] = typer.Option(None, "--lang", help=LANGUAGE_HELP),
) -> None:
    """Compare two JSON reports and show what moved between them."""
    console = render.build_console(plain=plain)
    _load_language(console, lang)

    threshold = None
    if fail_on:
        threshold = normalise_severity(fail_on)
        if threshold is None:
            render.problem(console, f"{t('unknown severity:')} {fail_on}",
                           f"{t('available:')} {', '.join(GATE_SEVERITIES)}")
            raise typer.Exit(2)

    try:
        comparison = compare_reports(load_report(before), load_report(after))
    except ReportError as exc:
        render.problem(console, t(str(exc)))
        raise typer.Exit(1)

    if format == "json":
        payload = json.dumps(comparison.to_dict(), indent=2, default=str, ensure_ascii=False)
        if output:
            Path(output).write_text(payload, encoding="utf-8", errors="replace")
        elif not quiet:
            console.print_json(payload)
    elif output:
        # A file rather than a terminal, so no colour and no box drawing goes in it.
        file_console = render.build_console(plain=True)
        with file_console.capture() as captured:
            render.diff_view(file_console, comparison, details=details)
        Path(output).write_text(captured.get(), encoding="utf-8", errors="replace")
    elif not quiet:
        render.diff_view(console, comparison, details=details)

    reasons = diff_gate_failures(comparison, fail_on=threshold)
    if reasons:
        render.gate_failure(reasons, output, plain=plain)
        raise typer.Exit(EXIT_GATE_FAILED)


@app.command()
def merge(
    reports: list[str] = typer.Argument(..., help="The JSON reports to read together"),
    format: str = typer.Option("text", "--format", "-f", help="Output format: text, html or json"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="Write to a file instead of the terminal"),
    plain: bool = typer.Option(False, "--plain", help="No colour, greppable"),
    quiet: bool = typer.Option(False, "--quiet", "-q", help="Suppress terminal output"),
    lang: Optional[str] = typer.Option(None, "--lang", help=LANGUAGE_HELP),
    fail_on: Optional[str] = typer.Option(
        None, "--fail-on",
        help="Exit 3 if any machine has a finding at this severity or worse",
    ),
) -> None:
    """Read several machines' reports together."""
    console = render.build_console(plain=plain)
    _load_language(console, lang)

    threshold = None
    if fail_on:
        threshold = normalise_severity(fail_on)
        if threshold is None:
            render.problem(console, f"{t('unknown severity:')} {fail_on}",
                           f"{t('available:')} {', '.join(GATE_SEVERITIES)}")
            raise typer.Exit(2)

    fleet = merge_reports(reports)
    if not fleet.machines:
        render.problem(console, t("no readable reports were given"))
        raise typer.Exit(1)

    if format == "json":
        payload = json.dumps(fleet.to_dict(), indent=2, default=str, ensure_ascii=False)
        if output:
            Path(output).write_text(payload, encoding="utf-8", errors="replace")
        elif not quiet:
            console.print_json(payload)
    elif format == "html":
        payload = generate_fleet_report(fleet)
        Path(output or "sysaudit_fleet.html").write_text(payload, encoding="utf-8", errors="replace")
        if not quiet:
            console.print(Text(f"{t('wrote')} {output or 'sysaudit_fleet.html'}", style="white"),
                          soft_wrap=True)
    elif output:
        file_console = render.build_console(plain=True)
        with file_console.capture() as captured:
            render.fleet_view(file_console, fleet)
        Path(output).write_text(captured.get(), encoding="utf-8", errors="replace")
    elif not quiet:
        render.fleet_view(console, fleet)

    if threshold:
        ceiling = SEVERITY_RANK[threshold]
        over = [m.hostname for m in fleet.machines
                if any(count and SEVERITY_RANK.get(level, 99) <= ceiling
                       for level, count in m.counts.items())]
        if over:
            render.gate_failure(
                [f"{len(over)} machine(s) have a finding at {threshold} or worse"],
                output, plain=plain,
            )
            raise typer.Exit(EXIT_GATE_FAILED)


@app.command()
def fix(
    report: str = typer.Argument(..., help="The JSON report to write a script from"),
    output: Optional[str] = typer.Option(
        None, "--output", "-o", help="Where to write it. Defaults to sysaudit_fix.sh or .ps1",
    ),
    severity: Optional[str] = typer.Option(
        None, "--severity", help="Only findings at this level or worse",
    ),
    modules: Optional[str] = typer.Option(
        None, "--modules", "-m", help="Only findings from these modules",
    ),
    plain: bool = typer.Option(False, "--plain", help="No colour, greppable"),
    lang: Optional[str] = typer.Option(None, "--lang", help=LANGUAGE_HELP),
) -> None:
    """Write a remediation script from a report. It runs nothing."""
    console = render.build_console(plain=plain)
    _load_language(console, lang)

    if severity and normalise_severity(severity) is None:
        render.problem(console, f"{t('unknown severity:')} {severity}",
                       f"{t('available:')} {', '.join(GATE_SEVERITIES)}")
        raise typer.Exit(2)

    try:
        payload = load_report(report)
    except ReportError as exc:
        render.problem(console, t(str(exc)))
        raise typer.Exit(1)

    chosen = [m.strip() for m in modules.split(",")] if modules else None
    findings = selected_findings(payload, severity=severity, modules=chosen)
    if not findings:
        console.print(Text(t("nothing to write a script for: that report has no findings that "
                             "anything can be run against"), style="bright_black"))
        raise typer.Exit(0)

    shell = shell_for(payload)
    path = Path(output or f"sysaudit_fix{SHELLS[shell]['extension']}")
    path.write_text(generate_script(payload, findings, shell), encoding="utf-8", errors="replace")

    render.script_written(console, path, findings)


@app.command()
def baseline(
    report: str = typer.Argument(..., help="The JSON report whose findings to accept"),
    output: Optional[str] = typer.Option(
        None, "--output", "-o", help="Where to write it. Defaults to sysaudit-baseline.toml",
    ),
    reason: str = typer.Option("", "--reason", help="A reason to write on every entry"),
    expires: str = typer.Option(
        "", "--expires",
        help=f"YYYY-MM-DD, or 'never'. Defaults to {config_module.DEFAULT_EXPIRY_DAYS} days from today",
    ),
    max_severity: Optional[str] = typer.Option(
        None, "--max-severity", help="Only accept findings at this level or below",
    ),
    plain: bool = typer.Option(False, "--plain", help="No colour, greppable"),
    lang: Optional[str] = typer.Option(None, "--lang", help=LANGUAGE_HELP),
) -> None:
    """Write a config file accepting everything a report found."""
    console = render.build_console(plain=plain)
    _load_language(console, lang)

    try:
        payload = load_report(report)
    except ReportError as exc:
        render.problem(console, t(str(exc)))
        raise typer.Exit(1)

    if max_severity and max_severity.strip().lower() not in GATE_SEVERITIES:
        render.problem(console, f"{t('unknown severity:')} {max_severity}",
                       f"{t('available:')} {', '.join(GATE_SEVERITIES)}")
        raise typer.Exit(2)

    try:
        expiry = config_module.default_expiry() if not expires else config_module._as_date(expires)
    except ConfigError as exc:
        render.problem(console, t(str(exc)))
        raise typer.Exit(2)

    entries = config_module.acceptances_from_report(
        payload, reason=reason, expires=expiry, max_severity=max_severity,
    )
    if not entries:
        console.print(Text(t("nothing to accept: that report has no findings that count"),
                           style="bright_black"))
        raise typer.Exit(0)

    path = Path(output or "sysaudit-baseline.toml")
    path.write_text(config_module.to_toml(entries, source=report), encoding="utf-8", errors="replace")

    render.baseline_written(console, path, entries, payload)


@app.command()
def explain(
    finding: str = typer.Argument(..., help="A finding id, such as SYS-011"),
    plain: bool = typer.Option(False, "--plain", help="No colour, greppable"),
    lang: Optional[str] = typer.Option(None, "--lang", help=LANGUAGE_HELP),
) -> None:
    """Say what one check looks for, without running anything."""
    console = render.build_console(plain=plain)
    _load_language(console, lang)

    variants = catalogue.explain(finding)
    if not variants:
        known = catalogue.identifiers()
        render.problem(console, f"{t('no such finding:')} {finding}",
                       t("there are {} of them, from {} to {}")
                       .replace("{}", str(len(known)), 1)
                       .replace("{}", known[0], 1)
                       .replace("{}", known[-1], 1))
        raise typer.Exit(1)

    render.explain_view(console, finding, variants)


@app.command()
def version() -> None:
    """Show SysAudit version."""
    render.build_console().print(f"sysaudit {__version__}")


@app.command(name="modules")
def list_modules(
    plain: bool = typer.Option(False, "--plain", help="No colour, greppable"),
    lang: Optional[str] = typer.Option(None, "--lang", help=LANGUAGE_HELP),
) -> None:
    """List available audit modules."""
    console = render.build_console(plain=plain)
    _load_language(console, lang)
    render.module_catalogue(console, CATALOGUE)


if __name__ == "__main__":
    app()
