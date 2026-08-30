"""Tests for what the operating system was told to protect itself from.

Nothing in this module is a way in on its own, so what the tests are mostly
checking is that a machine which is already configured properly stays quiet.
A hardening check that fires on a stock install is one people turn off.
"""

import pytest

from tests.conftest import patch

from sysaudit.models import Severity
from sysaudit.modules import hardening


@pytest.fixture
def proc(tmp_path, monkeypatch):
    """A fabricated /proc/sys, so the Linux half runs on any runner."""
    def write(**settings):
        for name, value in settings.items():
            path = tmp_path / name.replace("__", ".").replace(".", "/")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(f"{value}\n", encoding="utf-8")
        patch(monkeypatch, hardening, "PROC_SYS", tmp_path)
        patch(monkeypatch, hardening, "IS_LINUX", True)
    return write


def test_sysctl_reads_proc(proc):
    proc(kernel__randomize_va_space=2, net__ipv4__conf__all__rp_filter=1)
    assert hardening.sysctl("kernel.randomize_va_space") == 2
    assert hardening.sysctl("net.ipv4.conf.all.rp_filter") == 1
    assert hardening.sysctl("kernel.absent") is None


def test_aslr(proc):
    proc(kernel__randomize_va_space=0)
    findings = []
    hardening._check_aslr(findings)
    assert findings[0].id == "HARD-001"
    assert findings[0].severity is Severity.HIGH


def test_aslr_at_two_says_nothing(proc):
    proc(kernel__randomize_va_space=2)
    findings = []
    hardening._check_aslr(findings)
    assert findings == []


def test_a_machine_that_cannot_be_read_is_not_a_machine_with_aslr_off(proc):
    """An unreadable setting is unknown, and unknown must not become a finding."""
    proc(kernel__other=1)
    findings = []
    hardening._check_aslr(findings)
    assert findings == []


def test_kernel_settings_use_the_right_comparison(proc):
    # kptr_restrict is "min": 2 is stricter than the 1 that is wanted.
    # accept_redirects is "eq": 0 is the only acceptable value.
    proc(**{
        "kernel__yama__ptrace_scope": 1,
        "fs__protected_symlinks": 1,
        "fs__protected_hardlinks": 1,
        "fs__suid_dumpable": 0,
        "kernel__dmesg_restrict": 1,
        "kernel__kptr_restrict": 2,
        "net__ipv4__conf__all__accept_redirects": 0,
        "net__ipv4__conf__all__rp_filter": 2,
    })
    findings = []
    hardening._check_kernel_settings(findings)
    assert findings == []


def test_ptrace_scope_is_the_one_that_raises_the_level(proc):
    proc(**{"kernel__yama__ptrace_scope": 0, "kernel__dmesg_restrict": 1})
    findings = []
    hardening._check_kernel_settings(findings)
    assert findings[0].severity is Severity.MEDIUM

    proc(**{"kernel__yama__ptrace_scope": 1, "kernel__dmesg_restrict": 0})
    findings = []
    hardening._check_kernel_settings(findings)
    assert findings[0].severity is Severity.LOW


def test_settings_are_grouped_into_one_finding(proc):
    """Eight small settings must not outweigh a firewall that is off."""
    proc(**{
        "kernel__yama__ptrace_scope": 0,
        "fs__protected_symlinks": 0,
        "fs__suid_dumpable": 1,
        "kernel__dmesg_restrict": 0,
    })
    findings = []
    hardening._check_kernel_settings(findings)
    assert len(findings) == 1
    assert len(findings[0].details["settings"]) == 4


def test_unreadable_settings_are_counted_not_reported(proc):
    proc(**{"kernel__dmesg_restrict": 0})
    findings = []
    hardening._check_kernel_settings(findings)
    assert findings[0].details["unreadable"] == 7


# -- mandatory access control ----------------------------------------------


def _mac(monkeypatch, tmp_path, selinux=None, apparmor=None):
    patch(monkeypatch, hardening, "IS_LINUX", True)
    enforce = tmp_path / "enforce"
    if selinux is not None:
        enforce.write_text(selinux, encoding="utf-8")
    patch(monkeypatch, hardening, "SELINUX_ENFORCE", enforce)

    profiles = tmp_path / "profiles"
    if apparmor is not None:
        profiles.write_text(apparmor, encoding="utf-8")
    patch(monkeypatch, hardening, "APPARMOR_PROFILES", profiles)

    findings = []
    hardening._check_mandatory_access_control(findings)
    return findings


def test_selinux_enforcing_is_enough(monkeypatch, tmp_path):
    assert _mac(monkeypatch, tmp_path, selinux="1") == []


def test_apparmor_enforcing_is_enough(monkeypatch, tmp_path):
    profiles = "/usr/sbin/cupsd (enforce)\n/usr/bin/man (enforce)\n"
    assert _mac(monkeypatch, tmp_path, apparmor=profiles) == []


def test_apparmor_loaded_with_nothing_enforcing_is_not(monkeypatch, tmp_path):
    findings = _mac(monkeypatch, tmp_path, apparmor="/usr/bin/man (complain)\n")
    assert findings[0].id == "HARD-003"
    assert "no profile enforcing" in findings[0].description


def test_selinux_permissive_says_which_one_it_found(monkeypatch, tmp_path):
    findings = _mac(monkeypatch, tmp_path, selinux="0")
    assert "permissive" in findings[0].description


def test_neither_framework_present(monkeypatch, tmp_path):
    findings = _mac(monkeypatch, tmp_path)
    assert "neither SELinux nor AppArmor" in findings[0].description


# -- secure boot -----------------------------------------------------------


def test_efi_variable_is_read_past_its_attribute_bytes(monkeypatch, tmp_path):
    """The first four bytes are EFI attributes, and the value is the fifth."""
    patch(monkeypatch, hardening, "IS_LINUX", True)
    patch(monkeypatch, hardening, "IS_WINDOWS", False)
    patch(monkeypatch, hardening, "EFI_FIRMWARE", tmp_path)
    patch(monkeypatch, hardening, "EFI_VARS", tmp_path)

    (tmp_path / "SecureBoot-8be4df61").write_bytes(b"\x06\x00\x00\x00\x01")
    assert hardening._secure_boot_state() is True

    (tmp_path / "SecureBoot-8be4df61").write_bytes(b"\x06\x00\x00\x00\x00")
    assert hardening._secure_boot_state() is False


def test_a_bios_machine_has_no_secure_boot_to_report(monkeypatch, tmp_path):
    patch(monkeypatch, hardening, "IS_LINUX", True)
    patch(monkeypatch, hardening, "IS_WINDOWS", False)
    patch(monkeypatch, hardening, "EFI_FIRMWARE", tmp_path / "absent")

    findings = []
    hardening._check_secure_boot(findings)
    assert findings == []


def test_secure_boot_off_is_reported(monkeypatch, tmp_path):
    patch(monkeypatch, hardening, "IS_MACOS", False)
    patch(monkeypatch, hardening, "_secure_boot_state", lambda: False)
    findings = []
    hardening._check_secure_boot(findings)
    assert findings[0].id == "HARD-007"


# -- macOS -----------------------------------------------------------------


def test_macos_protections(monkeypatch):
    patch(monkeypatch, hardening, "IS_MACOS", True)
    answers = {("csrutil", "status"): "System Integrity Protection status: disabled.",
               ("spctl", "--status"): "assessments enabled"}
    patch(monkeypatch, hardening, "_run", lambda cmd, **kw: answers.get(tuple(cmd), ""))

    findings = []
    hardening._check_macos_protections(findings)
    assert findings[0].id == "HARD-004"
    assert [p["protection"] for p in findings[0].details["protections"]] == ["System Integrity Protection"]


def test_macos_with_both_on_says_nothing(monkeypatch):
    patch(monkeypatch, hardening, "IS_MACOS", True)
    patch(monkeypatch, hardening, "_run", lambda cmd, **kw: "enabled")
    findings = []
    hardening._check_macos_protections(findings)
    assert findings == []


def test_a_command_that_did_not_answer_is_not_a_protection_that_is_off(monkeypatch):
    patch(monkeypatch, hardening, "IS_MACOS", True)
    patch(monkeypatch, hardening, "_run", lambda cmd, **kw: "")
    findings = []
    hardening._check_macos_protections(findings)
    assert findings == []


# -- the trust store --------------------------------------------------------


def test_a_locally_added_authority_is_listed(monkeypatch, tmp_path):
    anchors = tmp_path / "anchors"
    anchors.mkdir()
    (anchors / "corp-internal.crt").write_text("x", encoding="utf-8")

    patch(monkeypatch, hardening, "IS_MACOS", False)
    patch(monkeypatch, hardening, "IS_WINDOWS", False)
    patch(monkeypatch, hardening, "LOCAL_CA_DIRECTORIES", (str(anchors),))
    patch(monkeypatch, hardening, "_interception_authorities", lambda: [])

    findings = []
    hardening._check_trust_store(findings)
    assert findings[0].id == "HARD-010"
    assert findings[0].severity is Severity.INFO
    assert findings[0].details["authorities"][0]["name"] == "corp-internal.crt"


def test_an_interception_product_outranks_the_inventory(monkeypatch, tmp_path):
    """This machine's HTTPS is being read by something, which is a different sentence."""
    patch(monkeypatch, hardening, "IS_MACOS", False)
    patch(monkeypatch, hardening, "IS_WINDOWS", False)
    patch(monkeypatch, hardening, "LOCAL_CA_DIRECTORIES", (str(tmp_path),))
    patch(monkeypatch, hardening, "_interception_authorities",
          lambda: [{"name": "Zscaler Root CA", "matched": "zscaler"}])

    findings = []
    hardening._check_trust_store(findings)
    assert len(findings) == 1
    assert findings[0].severity is Severity.HIGH
    assert "Zscaler" in findings[0].details["authorities"][0]["name"]


def test_a_stock_trust_store_says_nothing(monkeypatch, tmp_path):
    patch(monkeypatch, hardening, "IS_MACOS", False)
    patch(monkeypatch, hardening, "IS_WINDOWS", False)
    patch(monkeypatch, hardening, "LOCAL_CA_DIRECTORIES", (str(tmp_path / "absent"),))
    patch(monkeypatch, hardening, "_interception_authorities", lambda: [])

    findings = []
    hardening._check_trust_store(findings)
    assert findings == []


def test_interception_names_are_matched_case_insensitively(monkeypatch, tmp_path):
    bundle = tmp_path / "ca-certificates.crt"
    patch(monkeypatch, hardening, "IS_WINDOWS", False)
    patch(monkeypatch, hardening, "IS_MACOS", False)
    patch(monkeypatch, hardening, "LOCAL_CA_DIRECTORIES", ())
    real = hardening.Path
    monkeypatch.setattr(hardening, "Path",
                        lambda p: bundle if "ca-certificates" in str(p) else real(p))

    bundle.write_text("DO NOT EDIT\nmitmproxy\nISRG Root X1\n", encoding="utf-8")
    assert [e["matched"] for e in hardening._interception_authorities()] == ["mitmproxy"]

    bundle.write_text("ISRG Root X1\nDigiCert Global Root CA\n", encoding="utf-8")
    assert hardening._interception_authorities() == []


# -- what would be left to read ---------------------------------------------


def test_a_journal_that_ends_at_every_reboot(monkeypatch, tmp_path):
    patch(monkeypatch, hardening, "IS_LINUX", True)
    patch(monkeypatch, hardening, "JOURNAL_PERSISTENT", tmp_path / "absent")
    patch(monkeypatch, hardening, "_run", lambda cmd, **kw: "active")

    findings = []
    hardening._check_log_retention(findings)
    assert findings[0].id == "HARD-011"
    assert findings[0].severity is Severity.LOW
    assert [m["what"] for m in findings[0].details["missing"]] == ["a journal that survives a reboot"]


def test_auditd_installed_and_stopped(monkeypatch, tmp_path):
    journal = tmp_path / "journal"
    journal.mkdir()
    patch(monkeypatch, hardening, "IS_LINUX", True)
    patch(monkeypatch, hardening, "JOURNAL_PERSISTENT", journal)

    def answers(cmd, **kw):
        if cmd[1] == "is-active":
            return "inactive"
        return "auditd.service enabled"

    patch(monkeypatch, hardening, "_run", answers)
    findings = []
    hardening._check_log_retention(findings)
    assert [m["what"] for m in findings[0].details["missing"]] == ["auditd"]


def test_auditd_that_is_not_installed_is_not_a_missing_one(monkeypatch, tmp_path):
    """A machine that never had it is not a machine where somebody turned it off."""
    journal = tmp_path / "journal"
    journal.mkdir()
    patch(monkeypatch, hardening, "IS_LINUX", True)
    patch(monkeypatch, hardening, "JOURNAL_PERSISTENT", journal)
    patch(monkeypatch, hardening, "_run", lambda cmd, **kw: "" if cmd[1] != "is-active" else "inactive")

    findings = []
    hardening._check_log_retention(findings)
    assert findings == []


def test_a_machine_with_both_says_nothing(monkeypatch, tmp_path):
    journal = tmp_path / "journal"
    journal.mkdir()
    patch(monkeypatch, hardening, "IS_LINUX", True)
    patch(monkeypatch, hardening, "JOURNAL_PERSISTENT", journal)
    patch(monkeypatch, hardening, "_run", lambda cmd, **kw: "active")

    findings = []
    hardening._check_log_retention(findings)
    assert findings == []
