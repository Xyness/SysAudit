"""What the terminal prints, and the per-module record behind it."""

import asyncio
import io
import types

import pytest
from rich.console import Console

from sysaudit import engine, render
from sysaudit.models import AuditReport, Finding, ModuleRun, Severity


def _module(fn):
    module = types.SimpleNamespace()
    module.run = fn
    return module


def _finding(fid="TEST-001", severity=Severity.HIGH, module="system", **kwargs):
    defaults = dict(
        id=fid,
        title="Something worth knowing",
        description="It is like this.",
        severity=severity,
        recommendation="Change it.",
        module=module,
    )
    defaults.update(kwargs)
    return Finding(**defaults)


def _text(renderable, width=88) -> str:
    console = Console(file=io.StringIO(), width=width, no_color=True, highlight=False)
    console.print(renderable)
    return console.file.getvalue()


@pytest.fixture
def two_modules(monkeypatch):
    """One module that works and one that raises, both registered."""
    async def works(findings):
        findings.append(_finding())

    async def raises(findings):
        raise RuntimeError("no permission for /etc/shadow")

    monkeypatch.setattr(engine, "ALL_MODULES", {
        "system": _module(works),
        "network": _module(raises),
    })


def _audit() -> AuditReport:
    return asyncio.run(engine.run_audit(skip_cve=True))


# --- what the engine records ------------------------------------------------


def test_every_module_gets_a_run_record(two_modules):
    report = _audit()
    assert [run.name for run in report.modules] == ["system", "network"]
    assert report.modules[0].finding_count == 1


def test_a_module_that_raises_is_marked_failed(two_modules):
    report = _audit()
    network = report.modules[1]
    assert network.failed
    assert "no permission" in network.error


def test_module_records_reach_the_json(two_modules):
    payload = _audit().to_dict()
    assert [m["name"] for m in payload["modules"]] == ["system", "network"]
    assert payload["modules"][1]["failed"] is True


def test_rows_keep_the_order_they_were_asked_for(monkeypatch):
    async def quick(findings):
        pass

    async def slow(findings):
        await asyncio.sleep(0.05)

    # network finishes first, but the table is not a race result.
    monkeypatch.setattr(engine, "ALL_MODULES", {
        "system": _module(slow),
        "network": _module(quick),
    })
    assert [run.name for run in _audit().modules] == ["system", "network"]


# --- what the terminal prints -----------------------------------------------


@pytest.mark.parametrize("score, label", [
    (100, "LOW RISK"), (80, "LOW RISK"), (79, "MEDIUM RISK"),
    (60, "MEDIUM RISK"), (41, "HIGH RISK"), (0, "CRITICAL RISK"),
])
def test_the_band_is_read_off_the_score(score, label):
    assert render.band(score)[0] == label


def test_the_full_finding_id_is_printed():
    report = AuditReport(hostname="h", os="Linux", audit_date="now", duration_seconds=1.0,
                         findings=[_finding(fid="NETWORK-ERR", severity=Severity.INFO)])
    assert "NETWORK-ERR" in _text(render.findings_table(report))


def test_a_module_that_failed_shows_no_score():
    report = AuditReport(
        hostname="h", os="Linux", audit_date="now", duration_seconds=1.0,
        score_breakdown={"network": 100},
        modules=[ModuleRun(name="network", duration_seconds=0.2, failed=True, error="denied")],
    )
    printed = _text(render.module_table(report))
    # 100 for the checks it never ran would read as a clean module.
    assert "100" not in printed
    assert "denied" in printed


def test_cve_shows_no_score_of_its_own():
    report = AuditReport(
        hostname="h", os="Linux", audit_date="now", duration_seconds=1.0,
        score_breakdown={"system": 90},
        modules=[ModuleRun(name="cve", duration_seconds=4.7, finding_count=2)],
    )
    printed = _text(render.module_table(report))
    assert "90" not in printed


def test_a_machine_with_nothing_to_fix_says_so():
    report = AuditReport(hostname="h", os="Linux", audit_date="now", duration_seconds=1.0,
                         findings=[_finding(severity=Severity.INFO)], score=100)
    assert "nothing to fix" in _text(render.summary_panel(report))


def test_details_print_the_commands():
    report = AuditReport(hostname="h", os="Linux", audit_date="now", duration_seconds=1.0,
                         findings=[_finding(commands=["sudo chmod 640 /etc/shadow"])])
    assert "sudo chmod 640 /etc/shadow" in _text(render.findings_table(report, details=True))
    assert "sudo chmod" not in _text(render.findings_table(report, details=False))


def test_the_catalogue_names_every_module():
    console = Console(file=io.StringIO(), width=100, no_color=True, highlight=False)
    render.module_catalogue(console, engine.CATALOGUE)
    printed = console.file.getvalue()
    for name in ("system", "network", "auth", "files", "cve"):
        assert name in printed


def test_an_error_message_keeps_its_square_brackets():
    """console.print reads brackets as markup, and these messages are full of them.

    "[[accepted]] entry 1 has no id" printed as a formatted string arrives as
    "[] entry 1 has no id", which names a table that does not exist.
    """
    console = render.build_console(plain=True)
    with console.capture() as captured:
        render.problem(console, "config.toml: [[accepted]] entry 1 has no id")
    assert "[[accepted]] entry 1" in captured.get()


def test_a_problem_prints_its_hint_underneath():
    console = render.build_console(plain=True)
    with console.capture() as captured:
        render.problem(console, "unknown module: nope", "available: system, network")
    output = captured.get()
    assert "unknown module: nope" in output
    assert "available: system, network" in output
