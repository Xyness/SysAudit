"""Tests for comparing one audit against another."""

import json

import pytest

from sysaudit.compare import ReportError, compare_reports, finding_key, load_report, source_module

MODULES = ["system", "network", "auth", "files", "cve"]


def _finding(fid="SYS-001", title="t", severity="high", module="system", description="d"):
    return {
        "id": fid, "title": title, "description": description, "severity": severity,
        "recommendation": "r", "steps": [], "commands": [], "details": {}, "module": module,
    }


def _report(findings, modules=MODULES, failed=(), hostname="host", score=100, breakdown=None):
    return {
        "hostname": hostname,
        "os": "Linux",
        "audit_date": "2026-01-01 00:00:00 UTC",
        "duration_seconds": 1.0,
        "findings": findings,
        "score": score,
        "score_breakdown": breakdown or {"system": 100, "network": 100, "auth": 100, "files": 100},
        "counts": {"critical": 0, "high": 0, "medium": 0, "low": 0},
        "modules": [
            {"name": name, "duration_seconds": 0.1, "finding_count": 0,
             "failed": name in failed, "error": "boom" if name in failed else ""}
            for name in modules
        ],
    }


def test_key_separates_two_findings_that_share_an_id():
    """NET-005 has five things it can say, and they are not the same finding."""
    off = _finding("NET-005", "Firewall is disabled")
    unknown = _finding("NET-005", "Firewall state could not be read")
    assert finding_key(off) != finding_key(unknown)

    diff = compare_reports(_report([off]), _report([unknown]))
    assert [f["title"] for f in diff.fixed] == ["Firewall is disabled"]
    assert [f["title"] for f in diff.new] == ["Firewall state could not be read"]


def test_fixed_new_and_unchanged():
    before = _report([_finding("SYS-001", "gone"), _finding("SYS-002", "stays")])
    after = _report([_finding("SYS-002", "stays"), _finding("SYS-003", "arrived")])

    diff = compare_reports(before, after)
    assert [f["title"] for f in diff.fixed] == ["gone"]
    assert [f["title"] for f in diff.new] == ["arrived"]
    assert [f["title"] for f in diff.unchanged] == ["stays"]
    assert diff.changed == []


def test_a_count_that_moved_is_changed_not_unchanged():
    before = _report([_finding(description="12 world-writable files")])
    after = _report([_finding(description="2 world-writable files")])

    diff = compare_reports(before, after)
    assert len(diff.changed) == 1
    assert diff.changed[0]["was_description"] == "12 world-writable files"
    assert diff.changed[0]["description"] == "2 world-writable files"
    assert diff.unchanged == []


def test_a_severity_that_moved_is_changed():
    diff = compare_reports(
        _report([_finding(severity="critical")]),
        _report([_finding(severity="high")]),
    )
    assert len(diff.changed) == 1
    assert diff.changed[0]["was_severity"] == "critical"


def test_a_module_that_crashed_did_not_fix_anything():
    """The failure mode the whole thing exists to avoid.

    network stops early on the second run and reports none of what it looks at.
    Calling that a fix is exactly the wrong answer.
    """
    before = _report([_finding("NET-005", "Firewall is disabled", module="network")])
    after = _report([], failed=["network"])

    diff = compare_reports(before, after)
    assert diff.fixed == []
    assert len(diff.uncompared) == 1
    assert diff.uncompared[0]["state"] == "no longer looked for"
    assert "network" in diff.incomparable_modules


def test_a_module_that_was_not_run_is_not_compared():
    before = _report([_finding("FILE-002", "world writable", module="files")])
    after = _report([], modules=["system", "network", "auth"])

    diff = compare_reports(before, after)
    assert diff.fixed == []
    assert diff.incomparable_modules == ["cve", "files"]


def test_cve_findings_are_attributed_to_the_cve_module():
    """cve files under system, so only the id says --no-cve is why they are gone."""
    assert source_module(_finding("CVE-003", module="system")) == "cve"
    assert source_module(_finding("SYS-003", module="system")) == "system"

    before = _report([_finding("CVE-003", "critical CVEs", module="system")])
    after = _report([], modules=["system", "network", "auth", "files"])

    diff = compare_reports(before, after)
    assert diff.fixed == []
    assert len(diff.uncompared) == 1


def test_score_and_breakdown_deltas():
    before = _report([], score=60, breakdown={"system": 60, "network": 100})
    after = _report([], score=78, breakdown={"system": 78, "network": 100})

    diff = compare_reports(before, after)
    assert diff.score_delta == 18
    assert diff.breakdown_delta() == {"system": 18, "network": 0}


def test_two_different_machines_say_so():
    diff = compare_reports(_report([], hostname="laptop"), _report([], hostname="server"))
    assert diff.same_machine is False
    assert compare_reports(_report([]), _report([])).same_machine is True


def test_new_at_or_above():
    after = _report([
        _finding("A", "crit", severity="critical"),
        _finding("B", "med", severity="medium"),
        _finding("C", "note", severity="info"),
    ])
    diff = compare_reports(_report([]), after)
    assert [f["title"] for f in diff.new_at_or_above("critical")] == ["crit"]
    assert [f["title"] for f in diff.new_at_or_above("medium")] == ["crit", "med"]
    # info is context rather than something to do, and never gates a build.
    assert len(diff.new_at_or_above("low")) == 2


def test_a_report_without_a_module_list_still_compares():
    before = {"findings": [_finding("SYS-001", "gone")], "score": 90}
    after = {"findings": [], "score": 100}

    diff = compare_reports(before, after)
    assert [f["title"] for f in diff.fixed] == ["gone"]
    assert diff.incomparable_modules == []


def test_to_dict_is_json_serialisable():
    diff = compare_reports(_report([_finding()]), _report([]))
    payload = json.loads(json.dumps(diff.to_dict()))
    assert payload["counts"]["fixed"] == 1
    assert payload["before"]["hostname"] == "host"


def test_load_report_errors_are_readable(tmp_path):
    with pytest.raises(ReportError, match="No such file"):
        load_report(tmp_path / "absent.json")

    broken = tmp_path / "broken.json"
    broken.write_text("{not json", encoding="utf-8")
    with pytest.raises(ReportError, match="not JSON"):
        load_report(broken)

    wrong = tmp_path / "wrong.json"
    wrong.write_text('{"hello": 1}', encoding="utf-8")
    with pytest.raises(ReportError, match="not a sysaudit report"):
        load_report(wrong)


def test_load_report_round_trip(tmp_path):
    path = tmp_path / "r.json"
    path.write_text(json.dumps(_report([_finding()])), encoding="utf-8")
    assert load_report(path)["hostname"] == "host"
