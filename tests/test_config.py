"""Tests for the config file, and for what it is allowed to change."""

from datetime import date

import pytest

from sysaudit import config as config_module
from sysaudit.config import Acceptance, Config, ConfigError, from_dict
from sysaudit.engine import apply_config
from sysaudit.models import AuditReport, Finding, Severity
from sysaudit.scoring import calculate_scores


def _finding(fid="SYS-007", title="t", severity=Severity.MEDIUM, module="system"):
    return Finding(id=fid, title=title, description="d", severity=severity,
                   recommendation="r", details={}, module=module)


@pytest.fixture(autouse=True)
def _clean_active_config():
    """The active config is process-wide, so no test may leak one into the next."""
    config_module.reset()
    yield
    config_module.reset()


# -- reading the file ------------------------------------------------------


def test_profile_sets_the_expected_ports():
    assert from_dict({"profile": {"name": "server"}}).expected_ports == {22, 53, 80, 443}
    assert from_dict({"profile": {"name": "hardened"}}).expected_ports == set()
    # A laptop answering on 22 is worth a sentence; the default set says it is not.
    assert 22 in from_dict({}).expected_ports
    assert 22 not in from_dict({"profile": {"name": "workstation"}}).expected_ports


def test_explicit_ports_beat_the_profile():
    cfg = from_dict({"profile": {"name": "hardened"}, "network": {"expected_ports": [8080]}})
    assert cfg.expected_ports == {8080}


def test_unknown_profile_is_an_error():
    with pytest.raises(ConfigError, match="unknown profile"):
        from_dict({"profile": {"name": "laptop"}})


def test_unknown_severity_is_an_error():
    with pytest.raises(ConfigError, match="not one of"):
        from_dict({"severity": {"NET-001": "urgent"}})


def test_an_acceptance_needs_an_id():
    with pytest.raises(ConfigError, match="has no id"):
        from_dict({"accepted": [{"reason": "because"}]})


def test_expiry_accepts_a_date_a_string_and_never():
    assert from_dict({"accepted": [{"id": "A", "expires": date(2027, 1, 1)}]}).accepted[0].expires == date(2027, 1, 1)
    assert from_dict({"accepted": [{"id": "A", "expires": "2027-01-01"}]}).accepted[0].expires == date(2027, 1, 1)
    assert from_dict({"accepted": [{"id": "A", "expires": "never"}]}).accepted[0].expires is None
    assert from_dict({"accepted": [{"id": "A"}]}).accepted[0].expires is None

    with pytest.raises(ConfigError, match="not a YYYY-MM-DD"):
        from_dict({"accepted": [{"id": "A", "expires": "soon"}]})


def test_load_reports_a_broken_file_readably(tmp_path):
    path = tmp_path / "sysaudit.toml"
    path.write_text("this is not toml = = =", encoding="utf-8")
    with pytest.raises(ConfigError, match="not valid TOML"):
        config_module.load(path)

    with pytest.raises(ConfigError, match="No such file"):
        config_module.load(tmp_path / "absent.toml")


def test_load_round_trips_what_it_writes(tmp_path):
    entries = [Acceptance(id="NET-002", title='a "quoted" title', reason="the job", expires=date(2027, 1, 1))]
    path = tmp_path / "baseline.toml"
    path.write_text(config_module.to_toml(entries), encoding="utf-8")

    loaded = config_module.load(path).accepted
    assert len(loaded) == 1
    assert loaded[0].title == 'a "quoted" title'
    assert loaded[0].reason == "the job"
    assert loaded[0].expires == date(2027, 1, 1)


# -- matching --------------------------------------------------------------


def test_an_entry_without_a_title_accepts_every_variant():
    entry = Acceptance(id="NET-005")
    assert entry.matches(_finding("NET-005", "Firewall is disabled"))
    assert entry.matches(_finding("NET-005", "Firewall state could not be read"))


def test_an_entry_with_a_title_accepts_only_that_one():
    """The firewall being off on purpose and being unreadable are not one decision."""
    entry = Acceptance(id="NET-005", title="Firewall is disabled")
    assert entry.matches(_finding("NET-005", "Firewall is disabled"))
    assert not entry.matches(_finding("NET-005", "Firewall state could not be read"))


def test_ignored_paths_take_globs_and_directories():
    cfg = Config(ignore_paths=["/srv/build", "/var/tmp/*.log"])
    assert cfg.is_ignored("/srv/build/artifact")
    assert cfg.is_ignored("/srv/build")
    assert cfg.is_ignored("/var/tmp/nightly.log")
    assert not cfg.is_ignored("/srv/builder/x")
    assert not cfg.is_ignored("/etc/passwd")
    assert cfg.keep_paths(["/etc/passwd", "/srv/build/x"]) == ["/etc/passwd"]


# -- what it does to a run -------------------------------------------------


def test_severity_override_moves_a_finding():
    findings = [_finding("AUTH-011", severity=Severity.MEDIUM)]
    apply_config(findings, from_dict({"severity": {"AUTH-011": "low"}}))
    assert findings[0].severity is Severity.LOW


def test_an_accepted_finding_stays_in_the_report_and_leaves_the_score():
    findings = [_finding("SYS-007", severity=Severity.HIGH)]
    cfg = from_dict({"accepted": [{"id": "SYS-007", "reason": "the build helpers", "expires": "2099-01-01"}]})
    apply_config(findings, cfg)

    accepted = findings[0]
    assert accepted.accepted is True
    assert accepted.accepted_reason == "the build helpers"
    assert accepted.severity is Severity.HIGH  # still true, just not counted

    report = AuditReport(hostname="h", os="Linux", audit_date="now", duration_seconds=1.0,
                         findings=findings)
    calculate_scores(report)
    assert report.score == 100
    assert report.count_by_severity()["high"] == 0
    assert report.accepted_findings() == [accepted]

    # And the note explaining why the score is what it is.
    assert any(f.id == "CONF-001" for f in findings)


def test_an_expired_acceptance_brings_the_finding_back():
    findings = [_finding("SYS-007", severity=Severity.HIGH)]
    cfg = from_dict({"accepted": [{"id": "SYS-007", "reason": "was true once", "expires": "2020-01-01"}]})
    apply_config(findings, cfg)

    assert findings[0].accepted is False

    report = AuditReport(hostname="h", os="Linux", audit_date="now", duration_seconds=1.0,
                         findings=findings)
    calculate_scores(report)
    assert report.score == 90

    expired = [f for f in findings if f.id == "CONF-002"]
    assert len(expired) == 1
    assert "back in the score" in expired[0].description


def test_the_note_counts_acceptances_with_no_reason():
    findings = [_finding("A", severity=Severity.LOW), _finding("B", severity=Severity.LOW)]
    cfg = from_dict({"accepted": [{"id": "A", "reason": "because"}, {"id": "B"}]})
    apply_config(findings, cfg)

    note = next(f for f in findings if f.id == "CONF-001")
    assert "1 of them carry no reason" in note.description


def test_nothing_accepted_adds_no_notes():
    findings = [_finding("SYS-007")]
    apply_config(findings, Config())
    assert [f.id for f in findings] == ["SYS-007"]


# -- generating a baseline -------------------------------------------------


def test_generated_baseline_skips_informational_findings():
    report = {"findings": [
        {"id": "NET-002", "title": "exposed", "severity": "high"},
        {"id": "SYS-001", "title": "inventory", "severity": "info"},
    ]}
    entries = config_module.acceptances_from_report(report)
    assert [e.id for e in entries] == ["NET-002"]


def test_max_severity_keeps_the_loud_ones_out():
    report = {"findings": [
        {"id": "A", "title": "crit", "severity": "critical"},
        {"id": "B", "title": "med", "severity": "medium"},
    ]}
    assert [e.id for e in config_module.acceptances_from_report(report, max_severity="medium")] == ["B"]
    assert [e.id for e in config_module.acceptances_from_report(report)] == ["A", "B"]


def test_generated_entries_expire_by_default():
    """An exception nobody has to renew is one nobody remembers making."""
    entries = config_module.acceptances_from_report(
        {"findings": [{"id": "A", "title": "t", "severity": "low"}]},
        expires=config_module.default_expiry(),
    )
    assert entries[0].expires > config_module.today()
    assert not entries[0].expired()
