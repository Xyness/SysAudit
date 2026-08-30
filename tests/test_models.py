"""Tests for data models."""

from sysaudit.models import AuditReport, Finding, Severity


def _make_finding(severity: Severity, module: str = "system", fid: str = "TEST-001") -> Finding:
    return Finding(
        id=fid,
        title="Test finding",
        description="Test description",
        severity=severity,
        recommendation="Test recommendation",
        details={"key": "value"},
        module=module,
    )


def test_finding_to_dict():
    f = _make_finding(Severity.HIGH)
    d = f.to_dict()
    assert d["id"] == "TEST-001"
    assert d["severity"] == "high"
    assert d["module"] == "system"


def test_report_sorted_findings():
    report = AuditReport(
        hostname="test",
        os="Linux",
        audit_date="2025-01-01",
        duration_seconds=1.0,
        findings=[
            _make_finding(Severity.LOW, fid="F1"),
            _make_finding(Severity.CRITICAL, fid="F2"),
            _make_finding(Severity.MEDIUM, fid="F3"),
        ],
    )
    sorted_f = report.sorted_findings()
    assert sorted_f[0].severity == Severity.CRITICAL
    assert sorted_f[1].severity == Severity.MEDIUM
    assert sorted_f[2].severity == Severity.LOW


def test_report_count_by_severity():
    report = AuditReport(
        hostname="test",
        os="Linux",
        audit_date="2025-01-01",
        duration_seconds=1.0,
        findings=[
            _make_finding(Severity.CRITICAL, fid="F1"),
            _make_finding(Severity.CRITICAL, fid="F2"),
            _make_finding(Severity.HIGH, fid="F3"),
            _make_finding(Severity.INFO, fid="F4"),
        ],
    )
    counts = report.count_by_severity()
    assert counts["critical"] == 2
    assert counts["high"] == 1
    assert counts["medium"] == 0
    assert counts["low"] == 0


def test_report_to_dict():
    report = AuditReport(
        hostname="test-host",
        os="Linux 6.0",
        audit_date="2025-01-01",
        duration_seconds=5.2,
        findings=[_make_finding(Severity.HIGH)],
        score=90,
        score_breakdown={"system": 90},
    )
    d = report.to_dict()
    assert d["hostname"] == "test-host"
    assert d["score"] == 90
    assert len(d["findings"]) == 1
    assert "counts" in d
