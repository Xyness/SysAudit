"""Tests for the scoring engine."""

from sysaudit.models import AuditReport, Finding, Severity
from sysaudit.scoring import calculate_scores, compute_breakdown, compute_score


def _f(severity: Severity, module: str = "system", fid: str = "T-001") -> Finding:
    return Finding(
        id=fid, title="t", description="d",
        severity=severity, recommendation="r",
        details={}, module=module,
    )


def test_perfect_score():
    assert compute_score([]) == 100


def test_single_critical():
    assert compute_score([_f(Severity.CRITICAL)]) == 80


def test_max_critical_cap():
    findings = [_f(Severity.CRITICAL, fid=f"C{i}") for i in range(5)]
    score = compute_score(findings)
    assert score == 60  # capped at -40


def test_mixed_severities():
    findings = [
        _f(Severity.CRITICAL, fid="C1"),
        _f(Severity.HIGH, fid="H1"),
        _f(Severity.MEDIUM, fid="M1"),
        _f(Severity.LOW, fid="L1"),
    ]
    # -20 -10 -5 -2 = -37
    assert compute_score(findings) == 63


def test_info_no_penalty():
    findings = [_f(Severity.INFO, fid=f"I{i}") for i in range(10)]
    assert compute_score(findings) == 100


def test_score_floor_at_zero():
    findings = (
        [_f(Severity.CRITICAL, fid=f"C{i}") for i in range(5)]
        + [_f(Severity.HIGH, fid=f"H{i}") for i in range(5)]
        + [_f(Severity.MEDIUM, fid=f"M{i}") for i in range(5)]
        + [_f(Severity.LOW, fid=f"L{i}") for i in range(10)]
    )
    assert compute_score(findings) == 0


def test_breakdown_per_module():
    findings = [
        _f(Severity.HIGH, module="auth", fid="A1"),
        _f(Severity.MEDIUM, module="network", fid="N1"),
    ]
    bd = compute_breakdown(findings)
    assert bd["system"] == 100
    assert bd["auth"] == 90
    assert bd["network"] == 95
    assert bd["files"] == 100


def test_calculate_scores_updates_report():
    report = AuditReport(
        hostname="t", os="Linux", audit_date="now", duration_seconds=1.0,
        findings=[_f(Severity.HIGH, module="system")],
    )
    calculate_scores(report)
    assert report.score == 90
    assert "system" in report.score_breakdown
    assert report.score_breakdown["system"] == 90
