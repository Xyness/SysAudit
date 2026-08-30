"""A search that was stopped must not read as a search that found nothing.

run_command flattens a timeout, a missing binary and a permission error into
the same empty string, which is what makes one check safe to point at three
operating systems. The two searches that walk the filesystem need the half it
throws away, because for them an empty answer is otherwise a pass.
"""

from sysaudit import host
from sysaudit.models import Severity
from sysaudit.modules import files, system
from tests.conftest import patch


def test_run_command_status_separates_finished_from_empty():
    output, finished = host.run_command_status(["true"])
    assert output == "" and finished is True

    output, finished = host.run_command_status(["sh", "-c", "sleep 5"], timeout=1)
    assert output == "" and finished is False

    output, finished = host.run_command_status(["definitely-not-a-binary-here"])
    assert output == "" and finished is False

    # And the old contract is unchanged for everything that relies on it.
    assert host.run_command(["definitely-not-a-binary-here"]) == ""


def test_suid_search_that_was_killed_says_so(monkeypatch):
    patch(monkeypatch, system, "IS_LINUX", True)
    patch(monkeypatch, system, "_run_status", lambda cmd, **kw: ("", False))

    findings = []
    system._check_suid(findings)
    assert [f.id for f in findings] == ["SYS-020"]
    assert findings[0].severity is Severity.INFO


def test_suid_search_that_finished_and_found_nothing_says_nothing(monkeypatch):
    patch(monkeypatch, system, "IS_LINUX", True)
    patch(monkeypatch, system, "_run_status", lambda cmd, **kw: ("", True))

    findings = []
    system._check_suid(findings)
    assert findings == []


def test_suid_search_that_finished_still_reports_what_it_found(monkeypatch):
    patch(monkeypatch, system, "IS_LINUX", True)
    patch(monkeypatch, system, "_run_status", lambda cmd, **kw: ("/usr/bin/sudo\n/opt/thing\n", True))

    findings = []
    system._check_suid(findings)
    assert [f.id for f in findings] == ["SYS-007"]
    assert findings[0].details["unknown_suid"] == ["/opt/thing"]


def test_world_writable_search_that_was_killed(monkeypatch, tmp_path):
    patch(monkeypatch, files, "IS_WINDOWS", False)
    patch(monkeypatch, files, "_run_status", lambda cmd, **kw: ("", False))
    patch(monkeypatch, files.Path, "is_dir", lambda self: True)

    findings = []
    files._check_world_writable(findings)
    assert [f.id for f in findings] == ["FILE-006"]
    assert findings[0].details["directories"] == ["/etc", "/usr", "/var"]


def test_world_writable_search_that_finished_clean(monkeypatch):
    patch(monkeypatch, files, "IS_WINDOWS", False)
    patch(monkeypatch, files, "_run_status", lambda cmd, **kw: ("", True))
    patch(monkeypatch, files.Path, "is_dir", lambda self: True)

    findings = []
    files._check_world_writable(findings)
    assert findings == []


def test_a_partial_walk_reports_both_what_it_found_and_what_it_missed(monkeypatch):
    """One directory answered and two were cut off. Both halves are true."""
    patch(monkeypatch, files, "IS_WINDOWS", False)
    patch(monkeypatch, files.Path, "is_dir", lambda self: True)

    answers = iter([("/etc/shadow-\n", True), ("", False), ("", False)])
    patch(monkeypatch, files, "_run_status", lambda cmd, **kw: next(answers))

    findings = []
    files._check_world_writable(findings)
    assert {f.id for f in findings} == {"FILE-002", "FILE-006"}
    assert findings[0].details["directories"] == ["/usr", "/var"]
