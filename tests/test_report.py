"""Tests for the HTML report generator and how the report reaches the disk."""

import json

from sysaudit import host
from sysaudit.cli import write_report
from sysaudit.models import AuditReport, Finding, Severity
from sysaudit.report.generator import generate_html_report


def test_generate_html_report_returns_string():
    report = AuditReport(
        hostname="test-host",
        os="Linux 6.0",
        audit_date="2025-01-01 00:00:00 UTC",
        duration_seconds=2.5,
        findings=[
            Finding(
                id="TEST-001",
                title="Test finding",
                description="A test finding",
                severity=Severity.MEDIUM,
                recommendation="Fix it",
                details={"key": "value"},
                module="system",
            ),
        ],
        score=95,
        score_breakdown={"system": 95, "network": 100, "auth": 100, "files": 100},
    )
    html = generate_html_report(report)
    assert isinstance(html, str)
    assert "<!DOCTYPE html>" in html
    assert "test-host" in html
    assert "TEST-001" in html
    assert "Test finding" in html
    assert "SysAudit" in html


def test_report_contains_css_and_js():
    report = AuditReport(
        hostname="h",
        os="Linux",
        audit_date="now",
        duration_seconds=1.0,
        findings=[],
        score=100,
        score_breakdown={},
    )
    html = generate_html_report(report)
    assert "<style>" in html
    assert "<script" not in html, "the report is plain HTML and CSS now"
    assert "score__meter" in html


def _report_with(**kwargs) -> AuditReport:
    defaults = dict(
        hostname="test-host",
        os="Linux 6.0",
        audit_date="2025-01-01 00:00:00 UTC",
        duration_seconds=1.0,
        findings=[],
        score=100,
        score_breakdown={},
    )
    defaults.update(kwargs)
    return AuditReport(**defaults)


def test_report_renders_steps_and_commands():
    report = _report_with(
        score=80,
        findings=[
            Finding(
                id="TEST-002",
                title="Something to fix",
                description="It is broken.",
                severity=Severity.CRITICAL,
                recommendation="Unbreak it.",
                steps=["Look at the thing.", "Then unbreak it."],
                commands=["sudo unbreak --now"],
                module="system",
            ),
        ],
    )
    html = generate_html_report(report)

    assert "Look at the thing." in html
    assert "sudo unbreak --now" in html
    assert "How to fix" in html
    # Grouped under a heading rather than tagged one by one.
    assert 'id="critical"' in html


def test_findings_without_a_fix_have_no_empty_fix_block():
    report = _report_with(
        findings=[
            Finding(
                id="TEST-003",
                title="Just so you know",
                description="Context.",
                severity=Severity.INFO,
                recommendation="",
                module="system",
            ),
        ],
    )
    assert "How to fix" not in generate_html_report(report)


def test_summary_says_when_nothing_needs_attention():
    html = generate_html_report(_report_with())
    assert "Nothing found on this machine needs attention" in html


def test_summary_counts_what_needs_attention():
    findings = [
        Finding(id=f"T-{i}", title="t", description="d", severity=severity,
                recommendation="r", module="system")
        for i, severity in enumerate([Severity.CRITICAL, Severity.MEDIUM, Severity.MEDIUM])
    ]
    html = generate_html_report(_report_with(findings=findings, score=70))
    assert "3 findings need attention: 1 critical and 2 medium" in html


def test_report_is_written_as_utf8_whatever_the_locale(tmp_path):
    report = _report_with(hostname="PC-Frédéric")
    destination = tmp_path / "report.html"

    write_report(report, destination, "html")

    # Read back the way a browser does: the file announces UTF-8, so it has to be UTF-8.
    assert "PC-Frédéric" in destination.read_text(encoding="utf-8")


def test_json_report_keeps_accents_readable(tmp_path):
    report = _report_with(hostname="PC-Frédéric")
    destination = tmp_path / "report.json"

    write_report(report, destination, "json")

    assert json.loads(destination.read_text(encoding="utf-8"))["hostname"] == "PC-Frédéric"


def test_hostname_prefers_the_unicode_name_on_windows(monkeypatch):
    monkeypatch.setattr(host, "IS_WINDOWS", True)
    monkeypatch.setenv("COMPUTERNAME", "PC-Frédéric")
    assert host.hostname() == "PC-Frédéric"


def test_hostname_survives_a_name_that_did_not_decode(monkeypatch):
    monkeypatch.setattr(host, "IS_WINDOWS", False)
    monkeypatch.setattr(host.socket, "gethostname", lambda: "PC-Fr\udce9d\udce9ric")
    assert host.hostname().encode("utf-8")  # would raise on the raw surrogates
