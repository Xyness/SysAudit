"""The remediation script.

The property that matters is the one the whole design rests on: nothing in the
file runs. Everything else — which findings go in, which shell, how the prose
wraps — is arrangement.
"""

import shutil
import subprocess

import pytest

from sysaudit import i18n
from sysaudit.remediation import SHELLS, generate_script, selected_findings, shell_for


@pytest.fixture(autouse=True)
def _english():
    i18n.load("en")
    yield
    i18n.load("en")


def _finding(fid="NET-006", severity="critical", module="network", commands=None, accepted=False):
    return {
        "id": fid,
        "title": "No firewall detected",
        "description": "No active firewall was detected.",
        "severity": severity,
        "recommendation": "Put a default-deny inbound policy in place.",
        "steps": ["Allow the SSH port BEFORE enabling the firewall.", "Then enable it."],
        "commands": ["sudo ufw allow 22/tcp", "sudo ufw enable"] if commands is None else commands,
        "module": module,
        "accepted": accepted,
    }


def _report(findings, os_name="Linux 6.8"):
    return {"hostname": "laptop", "os": os_name, "audit_date": "2026-08-30 09:00:00 UTC",
            "findings": findings}


def _live_lines(script: str) -> list[str]:
    return [line for line in script.splitlines() if line.strip() and not line.lstrip().startswith("#")]


# -- the property the design rests on ---------------------------------------


def test_every_command_comes_out_commented():
    report = _report([_finding()])
    script = generate_script(report, selected_findings(report))

    assert "sudo ufw enable" in script
    assert "# sudo ufw enable" in script
    # The only live lines are the shell options, which do nothing on their own.
    assert _live_lines(script) == list(SHELLS["posix"]["preamble"])


def test_a_placeholder_is_left_as_a_placeholder():
    """It has to be filled in, and a script that guessed would be worse."""
    report = _report([_finding(commands=["sudo chmod u-s <path>"])])
    script = generate_script(report, selected_findings(report))
    assert "# sudo chmod u-s <path>" in script


def test_the_header_says_why_rather_than_just_that():
    report = _report([_finding()])
    script = generate_script(report, selected_findings(report))
    assert "NOTHING IN THIS FILE RUNS" in script
    assert "restarts the ssh daemon you are connected over" in script


def _a_working_bash() -> str | None:
    """A bash that can be asked to parse a file, or None if there is not one.

    Windows has a bash on PATH that is not one: the WSL launcher in System32,
    which reports that no distribution is installed and exits non-zero whatever
    it was asked to do. Probing it is the only way to tell the two apart.
    """
    bash = shutil.which("bash")
    if bash is None:
        return None
    try:
        probe = subprocess.run([bash, "-c", "exit 0"], capture_output=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    return bash if probe.returncode == 0 else None


def test_the_script_parses_as_a_shell_script(tmp_path):
    bash = _a_working_bash()
    if bash is None:
        pytest.skip("no bash on this machine to parse the script with")

    report = _report([_finding(), _finding("SYS-007", "medium", "system")])
    path = tmp_path / "fix.sh"
    path.write_text(generate_script(report, selected_findings(report)), encoding="utf-8")
    assert subprocess.run([bash, "-n", str(path)]).returncode == 0


# -- what goes in -----------------------------------------------------------


def test_informational_findings_are_not_in_it():
    """Their commands are there to help you look, not to change anything."""
    report = _report([_finding("SYS-001", "info", "system"), _finding()])
    assert [f["id"] for f in selected_findings(report)] == ["NET-006"]


def test_an_accepted_finding_is_not_reopened_by_a_script():
    report = _report([_finding(accepted=True), _finding("SYS-007", "medium", "system")])
    assert [f["id"] for f in selected_findings(report)] == ["SYS-007"]


def test_worst_first():
    report = _report([
        _finding("SYS-007", "medium", "system"),
        _finding("NET-006", "critical", "network"),
        _finding("AUTH-011", "low", "auth"),
    ])
    assert [f["id"] for f in selected_findings(report)] == ["NET-006", "SYS-007", "AUTH-011"]


def test_filtering_by_severity_and_module():
    report = _report([
        _finding("NET-006", "critical", "network"),
        _finding("SYS-007", "medium", "system"),
        _finding("AUTH-011", "low", "auth"),
    ])
    assert [f["id"] for f in selected_findings(report, severity="medium")] == ["NET-006", "SYS-007"]
    assert [f["id"] for f in selected_findings(report, modules=["auth"])] == ["AUTH-011"]
    assert selected_findings(report, severity="critical", modules=["auth"]) == []


def test_a_finding_with_nothing_to_run_says_so():
    report = _report([_finding(commands=[])])
    script = generate_script(report, selected_findings(report))
    assert "There is nothing to run for this one" in script


# -- which shell ------------------------------------------------------------


def test_the_shell_follows_the_report_not_the_machine():
    """The commands in a report were chosen for the machine it came from."""
    assert shell_for(_report([], os_name="Linux 6.8")) == "posix"
    assert shell_for(_report([], os_name="Windows-10-10.0.19045-SP0")) == "powershell"
    assert shell_for(_report([], os_name="macOS-14.5-arm64")) == "posix"


def test_a_windows_report_gets_a_powershell_header():
    report = _report([_finding(commands=["Set-NetFirewallProfile -Enabled True"])],
                     os_name="Windows-10")
    script = generate_script(report, selected_findings(report))
    assert script.startswith("#Requires -Version 5.1")
    assert "# Set-NetFirewallProfile -Enabled True" in script


# -- the prose --------------------------------------------------------------


def test_long_prose_wraps_on_words():
    report = _report([_finding()])
    script = generate_script(report, selected_findings(report))
    for line in script.splitlines():
        assert len(line) <= 80, line


def test_the_prose_is_translated_and_the_commands_are_not():
    i18n.load("fr")
    report = _report([_finding()])
    script = generate_script(report, selected_findings(report))

    assert "Aucun pare-feu détecté" in script
    assert "# sudo ufw enable" in script
    assert "RIEN DANS CE FICHIER NE S'EXÉCUTE" in script or "NOTHING IN THIS FILE RUNS" in script
