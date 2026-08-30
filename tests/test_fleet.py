"""Several machines' reports read together.

The arithmetic is the easy half. The half worth testing is what the fleet view
refuses to do: count one machine twice, average in a report that describes a
machine as it was three weeks ago, or let a crashed module pass unremarked.
"""

import json

import pytest

from sysaudit.fleet import STALE_AFTER_DAYS, merge_reports
from sysaudit.report.fleet import generate_fleet_report


def _report(hostname, score=80, date="2026-08-30 09:00:00 UTC", findings=(), failed=()):
    return {
        "hostname": hostname,
        "os": "Linux",
        "audit_date": date,
        "score": score,
        "counts": {"critical": 0, "high": 0, "medium": 0, "low": 0},
        "findings": list(findings),
        "score_breakdown": {},
        "modules": [
            {"name": name, "failed": name in failed, "duration_seconds": 0.1, "finding_count": 0}
            for name in ("system", "network", "auth", "files")
        ],
    }


def _finding(fid, title, severity="high", module="network"):
    return {"id": fid, "title": title, "severity": severity, "module": module,
            "description": "d", "accepted": False}


def _write(tmp_path, name, report):
    path = tmp_path / f"{name}.json"
    path.write_text(json.dumps(report), encoding="utf-8")
    return str(path)


def test_scores_and_totals(tmp_path):
    a = _report("a", score=60)
    a["counts"] = {"critical": 1, "high": 2, "medium": 0, "low": 0}
    b = _report("b", score=90)
    b["counts"] = {"critical": 0, "high": 1, "medium": 3, "low": 0}

    fleet = merge_reports([_write(tmp_path, "a", a), _write(tmp_path, "b", b)])
    assert len(fleet.machines) == 2
    assert fleet.average_score == 75
    assert fleet.totals() == {"critical": 1, "high": 3, "medium": 3, "low": 0}
    # Worst first, because that is the machine somebody has to go and look at.
    assert fleet.machines[0].hostname == "a"


def test_the_same_host_twice_is_one_machine(tmp_path):
    """Counting one machine twice gets the arithmetic wrong the flattering way."""
    old = _report("web-01", score=40, date="2026-08-01 09:00:00 UTC")
    new = _report("web-01", score=90, date="2026-08-30 09:00:00 UTC")

    fleet = merge_reports([_write(tmp_path, "old", old), _write(tmp_path, "new", new)])
    assert len(fleet.machines) == 1
    assert fleet.machines[0].score == 90
    assert fleet.duplicates == ["web-01"]


def test_the_newer_report_wins_whichever_order_they_arrive_in(tmp_path):
    old = _write(tmp_path, "old", _report("h", score=40, date="2026-08-01 09:00:00 UTC"))
    new = _write(tmp_path, "new", _report("h", score=90, date="2026-08-30 09:00:00 UTC"))

    assert merge_reports([new, old]).machines[0].score == 90
    assert merge_reports([old, new]).machines[0].score == 90


def test_a_report_much_older_than_the_others_is_called_out(tmp_path):
    """It describes a machine as it was, which is not what a fleet view is for."""
    fresh = _write(tmp_path, "fresh", _report("fresh", date="2026-08-30 09:00:00 UTC"))
    old = _write(tmp_path, "old", _report("old", date="2026-08-01 09:00:00 UTC"))

    fleet = merge_reports([fresh, old])
    assert [m.hostname for m in fleet.stale] == ["old"]
    assert fleet.machines[0].stale_days if fleet.machines[0].hostname == "old" else True


def test_staleness_is_measured_against_the_pile_not_the_clock(tmp_path):
    """A fleet audited last month still reads correctly when opened this month."""
    a = _write(tmp_path, "a", _report("a", date="2020-01-01 09:00:00 UTC"))
    b = _write(tmp_path, "b", _report("b", date="2020-01-02 09:00:00 UTC"))

    fleet = merge_reports([a, b])
    assert fleet.stale == []
    assert all(m.stale_days <= STALE_AFTER_DAYS for m in fleet.machines)


def test_a_crashed_module_is_named(tmp_path):
    path = _write(tmp_path, "a", _report("a", failed=("network",)))
    fleet = merge_reports([path])
    assert [m.hostname for m in fleet.failed] == ["a"]
    assert fleet.machines[0].failed_modules == ["network"]


def test_shared_findings_are_the_ones_worth_fixing_once(tmp_path):
    everywhere = _finding("NET-006", "No firewall detected", "critical")
    here_only = _finding("SYS-007", "Non-standard SUID binaries found", "medium", "system")

    a = _write(tmp_path, "a", _report("a", findings=[everywhere, here_only]))
    b = _write(tmp_path, "b", _report("b", findings=[everywhere]))
    c = _write(tmp_path, "c", _report("c", findings=[everywhere]))

    fleet = merge_reports([a, b, c])
    shared = fleet.shared_findings()
    assert [e["id"] for e in shared] == ["NET-006"]
    assert sorted(shared[0]["machines"]) == ["a", "b", "c"]

    alone = fleet.only_here()
    assert [(e["id"], e["machine"]) for e in alone] == [("SYS-007", "a")]


def test_the_same_id_saying_two_things_is_two_problems(tmp_path):
    off = _finding("NET-005", "Firewall is disabled", "critical")
    unknown = _finding("NET-005", "Firewall state could not be read", "high")

    a = _write(tmp_path, "a", _report("a", findings=[off]))
    b = _write(tmp_path, "b", _report("b", findings=[unknown]))

    assert merge_reports([a, b]).shared_findings() == []


def test_informational_and_accepted_findings_are_not_fleet_problems(tmp_path):
    note = _finding("SYS-001", "System information", "info", "system")
    lived_with = {**_finding("NET-002", "Ports exposed on all interfaces"), "accepted": True}

    a = _write(tmp_path, "a", _report("a", findings=[note, lived_with]))
    b = _write(tmp_path, "b", _report("b", findings=[note, lived_with]))

    fleet = merge_reports([a, b])
    assert fleet.shared_findings() == []
    assert fleet.only_here() == []


def test_a_file_that_is_not_a_report_is_named_and_skipped(tmp_path):
    good = _write(tmp_path, "good", _report("good"))
    bad = tmp_path / "notes.json"
    bad.write_text('{"hello": 1}', encoding="utf-8")

    fleet = merge_reports([good, str(bad), str(tmp_path / "absent.json")])
    assert [m.hostname for m in fleet.machines] == ["good"]
    assert len(fleet.unreadable) == 2


def test_the_html_page_stands_on_its_own(tmp_path):
    a = _write(tmp_path, "a", _report("a", score=60, findings=[_finding("NET-006", "No firewall detected", "critical")]))
    b = _write(tmp_path, "b", _report("b", score=90, findings=[_finding("NET-006", "No firewall detected", "critical")]))

    html = generate_fleet_report(merge_reports([a, b]))
    assert "<!DOCTYPE html>" in html
    assert "No firewall detected" in html
    assert "2&times;" in html or "2×" in html
    # Nothing to fetch: the stylesheet travels with the page.
    assert "<style>" in html and "http-equiv" not in html


def test_to_dict_is_json_serialisable(tmp_path):
    fleet = merge_reports([_write(tmp_path, "a", _report("a"))])
    payload = json.loads(json.dumps(fleet.to_dict()))
    assert payload["count"] == 1
    assert payload["average_score"] == 80
