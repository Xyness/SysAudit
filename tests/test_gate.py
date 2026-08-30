"""Tests for the pipeline gate."""

from sysaudit.compare import compare_reports
from sysaudit.gate import diff_gate_failures, gate_failures, normalise_severity
from tests.test_compare import _finding, _report


def test_fail_on_matches_that_severity_and_worse():
    report = _report([_finding(severity="high")])
    report["counts"] = {"critical": 0, "high": 1, "medium": 0, "low": 0}

    assert gate_failures(report, fail_on="critical") == []
    assert len(gate_failures(report, fail_on="high")) == 1
    assert len(gate_failures(report, fail_on="low")) == 1


def test_info_never_gates_a_build():
    report = _report([_finding(severity="info") for _ in range(5)])
    assert gate_failures(report, fail_on="low") == []


def test_min_score():
    report = _report([], score=72)
    assert gate_failures(report, min_score=70) == []
    assert "72" in gate_failures(report, min_score=90)[0]


def test_strict_catches_a_module_that_stopped_early():
    """A crashed module scores 100 for the checks it never ran."""
    report = _report([], failed=["auth"])
    assert gate_failures(report) == []
    reasons = gate_failures(report, strict=True)
    assert len(reasons) == 1
    assert "auth" in reasons[0]


def test_reasons_accumulate():
    report = _report([_finding(severity="critical")], failed=["files"], score=40)
    report["counts"] = {"critical": 1, "high": 0, "medium": 0, "low": 0}
    assert len(gate_failures(report, fail_on="high", min_score=90, strict=True)) == 3


def test_a_clean_report_passes_everything():
    assert gate_failures(_report([]), fail_on="low", min_score=100, strict=True) == []


def test_normalise_severity():
    assert normalise_severity("HIGH") == "high"
    assert normalise_severity(" critical ") == "critical"
    assert normalise_severity("info") is None
    assert normalise_severity("urgent") is None


def test_diff_gate_fails_on_what_got_worse_not_on_what_is_wrong():
    """A machine that was already broken and did not get worse still passes."""
    standing = _report([_finding("SYS-001", "old problem", severity="critical")])
    diff = compare_reports(standing, standing)
    assert diff_gate_failures(diff, fail_on="critical") == []

    worse = _report([
        _finding("SYS-001", "old problem", severity="critical"),
        _finding("NET-005", "new problem", severity="critical"),
    ])
    assert len(diff_gate_failures(compare_reports(standing, worse), fail_on="critical")) == 1


def test_a_module_missing_from_one_side_is_reported_but_does_not_fail():
    """--no-cve on one run and not the other is the ordinary way to get here."""
    diff = compare_reports(_report([]), _report([], modules=["system"]))
    assert diff.incomparable_modules
    assert diff_gate_failures(diff, fail_on="low") == []
