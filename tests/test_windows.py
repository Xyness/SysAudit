"""Windows checks, exercised with fabricated OS answers so they run anywhere."""

import asyncio
from pathlib import Path

import pytest

from tests.conftest import patch

from sysaudit import engine
from sysaudit import host
from sysaudit.host import to_bool, to_int
from sysaudit.models import Severity
from sysaudit.modules import auth, containers, cve, files, hardening, network, secrets, system



def _run(module) -> list:
    findings = []
    asyncio.run(module.run(findings))
    return findings


def _ids(findings) -> set:
    return {f.id for f in findings}


def _one(findings, finding_id):
    matches = [f for f in findings if f.id == finding_id]
    assert matches, f"{finding_id} not found in {sorted(_ids(findings))}"
    return matches[0]


def _answers(mapping: dict):
    """A powershell_json stub that answers by what the expression asks for."""
    def fake(expression, **kwargs):
        for marker, rows in mapping.items():
            if marker in expression:
                return rows
        return []
    return fake


# --- system -----------------------------------------------------------------

@pytest.mark.parametrize("path, expected", [
    (r"C:\Program Files\App\service.exe", True),
    (r'"C:\Program Files\App\service.exe"', False),
    (r"C:\Windows\system32\svchost.exe -k netsvcs", False),
    (r"C:\Apps\service.exe --flag with spaces", False),
    ("", False),
])
def test_unquoted_service_path(path, expected):
    assert system.is_unquoted_service_path(path) is expected


def test_running_services_are_inventoried_and_screened(as_windows, monkeypatch):
    as_windows(system)
    patch(monkeypatch, system, "powershell_json", _answers({"Win32_Service": [
        {"Name": "Spooler", "DisplayName": "Print Spooler", "PathName": r"C:\Windows\System32\spoolsv.exe"},
        {"Name": "xmrig", "DisplayName": "Updater", "PathName": r"C:\ProgramData\xmrig.exe"},
    ]}))

    findings = []
    system._check_services(findings)

    assert _one(findings, "SYS-004").details["count"] == 2
    assert _one(findings, "SYS-003").severity is Severity.HIGH


def test_unquoted_service_paths_are_reported(as_windows, monkeypatch):
    as_windows(system)
    patch(monkeypatch, system, "powershell_json", _answers({"Win32_Service": [
        {"Name": "Vendor", "PathName": r"C:\Program Files\Vendor\agent.exe", "StartName": "LocalSystem"},
        {"Name": "Spooler", "PathName": r"C:\Windows\System32\spoolsv.exe", "StartName": "LocalSystem"},
    ]}))

    findings = []
    system._check_service_paths(findings)

    assert _one(findings, "SYS-010").details["services"] == [
        {"service": "Vendor", "path": r"C:\Program Files\Vendor\agent.exe", "runs_as": "LocalSystem"},
    ]


def test_scheduled_task_running_encoded_powershell_is_flagged(as_windows, monkeypatch):
    as_windows(system)
    patch(monkeypatch, system, "powershell_json", _answers({"Get-ScheduledTask": [
        {"Name": r"\Updater", "Action": "powershell.exe -enc SQBFAFgA"},
        {"Name": r"\Microsoft\Windows\Defrag\ScheduledDefrag", "Action": "defrag.exe -c"},
    ]}))

    findings = []
    system._check_scheduled_tasks(findings)

    assert _one(findings, "SYS-006").details["count"] == 2
    assert _one(findings, "SYS-005").details["suspicious_entries"] == [r"\Updater: powershell.exe -enc SQBFAFgA"]


def test_disabled_uac_is_reported(as_windows, monkeypatch):
    as_windows(system)
    patch(monkeypatch, system, "registry_value", lambda root, key, name: {"EnableLUA": 0}.get(name))

    findings = []
    system._check_uac(findings)

    assert _one(findings, "SYS-011").severity is Severity.HIGH


def test_silent_elevation_is_reported_when_uac_is_on(as_windows, monkeypatch):
    as_windows(system)
    values = {"EnableLUA": 1, "ConsentPromptBehaviorAdmin": 0}
    patch(monkeypatch, system, "registry_value", lambda root, key, name: values.get(name))

    findings = []
    system._check_uac(findings)

    assert _one(findings, "SYS-011").severity is Severity.MEDIUM


def test_always_install_elevated_needs_both_hives(as_windows, monkeypatch):
    as_windows(system)

    def only_machine(root, key, name):
        return 1 if (name == "AlwaysInstallElevated" and root == "HKLM") else None

    findings = []
    patch(monkeypatch, system, "registry_value", only_machine)
    system._check_uac(findings)
    assert "SYS-012" not in _ids(findings)

    patch(monkeypatch, system, "registry_value", lambda root, key, name: 1 if name == "AlwaysInstallElevated" else None)
    system._check_uac(findings)
    assert _one(findings, "SYS-012").severity is Severity.CRITICAL


def test_defender_off_is_worse_when_nothing_replaces_it(as_windows, monkeypatch):
    as_windows(system)
    defender_off = {"Get-MpComputerStatus": [{"RealTimeProtectionEnabled": False, "AntivirusSignatureAge": 1}]}

    patch(monkeypatch, system, "powershell_json", _answers(defender_off))
    alone = []
    system._check_antivirus(alone)
    assert _one(alone, "SYS-013").severity is Severity.HIGH

    patch(monkeypatch, system, "powershell_json", _answers({
        **defender_off,
        "AntiVirusProduct": [{"displayName": "Acme Antivirus"}],
    }))
    replaced = []
    system._check_antivirus(replaced)
    assert _one(replaced, "SYS-013").severity is Severity.MEDIUM
    assert "Acme Antivirus" in _one(replaced, "SYS-013").description


def test_stale_signatures_are_reported(as_windows, monkeypatch):
    as_windows(system)
    patch(monkeypatch, system, "powershell_json", _answers({
        "Get-MpComputerStatus": [{"RealTimeProtectionEnabled": True, "AntivirusSignatureAge": 30}],
    }))

    findings = []
    system._check_antivirus(findings)

    assert _one(findings, "SYS-014").details["signature_age_days"] == 30


def test_update_age_decides_between_behind_and_current(as_windows, monkeypatch):
    as_windows(system)

    patch(monkeypatch, system, "powershell_json", _answers({"Get-HotFix": [{"Id": "KB5000001", "Days": 200}]}))
    behind = []
    system._check_windows_updates(behind)
    assert _one(behind, "SYS-008").severity is Severity.MEDIUM

    patch(monkeypatch, system, "powershell_json", _answers({"Get-HotFix": [{"Id": "KB5000002", "Days": 3}]}))
    current = []
    system._check_windows_updates(current)
    assert _one(current, "SYS-009").severity is Severity.INFO


def test_missing_package_manager_is_not_reported_as_up_to_date(monkeypatch):
    patch(monkeypatch, system, "IS_LINUX", True)
    patch(monkeypatch, system, "IS_WINDOWS", False)
    patch(monkeypatch, system, "_run", lambda *args, **kwargs: "")

    findings = []
    system._check_outdated_packages(findings)

    assert _one(findings, "SYS-009").title == "Package update state unknown"


# --- network ----------------------------------------------------------------

def test_windows_ports_are_sorted_by_what_they_mean(as_windows, monkeypatch):
    as_windows(network)
    patch(monkeypatch, network, "_listening_sockets", lambda: [
        {"port": port, "address": "0.0.0.0", "process": "", "raw": f"tcp 0.0.0.0:{port}"}
        for port in (3389, 445, 135, 49702, 8080, 4444, 443)
    ])

    findings = []
    network._check_listening_ports(findings)

    exposed = {entry["port"] for entry in _one(findings, "NET-002").details["exposed_ports"]}
    assert exposed == {8080, 4444}, "RPC, SMB, RDP and dynamic ports get their own treatment"
    assert _one(findings, "NET-009").severity is Severity.HIGH
    assert {p["port"] for p in _one(findings, "NET-010").details["ports"]} == {445, 135}
    assert _one(findings, "NET-003").severity is Severity.CRITICAL
    assert _one(findings, "NET-004").details["count"] == 7


@pytest.mark.parametrize("profiles, expected", [
    ({"Domain": True, "Private": True, "Public": True}, ("NET-005", Severity.INFO)),
    ({"Domain": True, "Private": True, "Public": False}, ("NET-006", Severity.HIGH)),
    ({"Domain": False, "Private": False, "Public": False}, ("NET-006", Severity.CRITICAL)),
])
def test_firewall_profiles_drive_the_severity(as_windows, monkeypatch, profiles, expected):
    as_windows(network)
    patch(monkeypatch, network, "_windows_firewall_profiles", lambda: profiles)

    findings = []
    network._check_windows_firewall(findings)

    finding_id, severity = expected
    assert _one(findings, finding_id).severity is severity


def test_unreadable_firewall_state_is_not_a_pass(as_windows, monkeypatch):
    as_windows(network)
    patch(monkeypatch, network, "_windows_firewall_profiles", lambda: {"Domain": None, "Private": None, "Public": None})

    findings = []
    network._check_windows_firewall(findings)

    assert _one(findings, "NET-005").title == "Firewall state unavailable"


# --- auth -------------------------------------------------------------------

def test_enabled_account_without_a_password_is_critical(as_windows, monkeypatch):
    as_windows(auth)
    patch(monkeypatch, auth, "powershell_json", _answers({"Get-LocalUser": [
        {"Name": "kiosk", "Enabled": True, "PasswordRequired": False, "Sid": "S-1-5-21-1-1-1-1001"},
        {"Name": "WDAGUtilityAccount", "Enabled": False, "PasswordRequired": False, "Sid": "S-1-5-21-1-1-1-504"},
    ]}))

    findings = []
    auth._check_local_accounts(findings)

    assert _one(findings, "AUTH-004").details["users"] == ["kiosk"]


def test_enabled_guest_account_is_found_by_sid(as_windows, monkeypatch):
    as_windows(auth)
    patch(monkeypatch, auth, "powershell_json", _answers({"Get-LocalUser": [
        {"Name": "Invite", "Enabled": True, "PasswordRequired": True, "Sid": "S-1-5-21-1-1-1-501"},
    ]}))

    findings = []
    auth._check_local_accounts(findings)

    assert _one(findings, "AUTH-013").details["accounts"] == ["Invite"]


def test_administrators_are_inventoried(as_windows, monkeypatch):
    as_windows(auth)
    patch(monkeypatch, auth, "powershell_json", _answers({"Get-LocalGroupMember": [
        {"Name": "PC\\alice", "ObjectClass": "User", "PrincipalSource": "Local"},
    ]}))

    findings = []
    auth._check_local_accounts(findings)

    assert _one(findings, "AUTH-012").details["members"][0]["name"] == "PC\\alice"


def test_windows_password_policy_flags_length_and_lockout(as_windows, monkeypatch):
    as_windows(auth)
    patch(monkeypatch, auth, "powershell_json", _answers({"WinNT": [
        {"MinPasswordLength": 4, "MaxPasswordAge": 0, "PasswordHistoryLength": 0, "LockoutThreshold": 0},
    ]}))

    findings = []
    auth._check_password_policy(findings)

    issues = _one(findings, "AUTH-011").details["issues"]
    assert len(issues) == 2


def test_rdp_without_network_level_authentication(as_windows, monkeypatch):
    as_windows(auth)
    values = {"fDenyTSConnections": 0, "UserAuthentication": 0}
    patch(monkeypatch, auth, "registry_value", lambda root, key, name: values.get(name))

    findings = []
    auth._check_remote_desktop(findings)
    assert _one(findings, "AUTH-014").severity is Severity.HIGH

    values["UserAuthentication"] = 1
    protected = []
    auth._check_remote_desktop(protected)
    assert protected == []


def test_failed_logon_log_that_cannot_be_read_says_so(as_windows, monkeypatch):
    as_windows(auth)
    patch(monkeypatch, auth, "powershell_json", lambda *args, **kwargs: [])

    findings = []
    auth._check_failed_logins(findings)

    assert _one(findings, "AUTH-008").severity is Severity.INFO


def test_failed_logons_above_the_threshold(as_windows, monkeypatch):
    as_windows(auth)
    patch(monkeypatch, auth, "powershell_json", _answers({"Get-WinEvent": [{"Count": 312}]}))

    findings = []
    auth._check_failed_logins(findings)

    assert _one(findings, "AUTH-009").severity is Severity.HIGH


# --- files ------------------------------------------------------------------

def test_program_directories_writable_by_users(as_windows, monkeypatch):
    as_windows(files)
    patch(monkeypatch, files, "_weak_acl_entries", lambda *args, **kwargs: [
        {"Path": r"C:\Program Files\Vendor", "Identity": "BUILTIN\\Users", "Rights": "Modify, Synchronize"},
    ])

    findings = []
    files._check_world_writable(findings)

    assert _one(findings, "FILE-002").severity is Severity.HIGH


def test_readable_registry_hives_are_critical(as_windows, monkeypatch):
    as_windows(files)
    patch(monkeypatch, files, "_weak_acl_entries", lambda *args, **kwargs: [
        {"Path": r"C:\Windows\System32\config\SAM", "Identity": "BUILTIN\\Users", "Rights": "ReadAndExecute"},
    ])

    findings = []
    files._check_sensitive_permissions(findings)

    assert _one(findings, "FILE-003").severity is Severity.CRITICAL


def test_answer_file_left_behind_is_worse_when_it_holds_a_password(as_windows, monkeypatch, tmp_path):
    as_windows(files)
    patch(monkeypatch, files, "system_drive", lambda: tmp_path)
    panther = tmp_path / "Windows" / "Panther"
    panther.mkdir(parents=True)
    answer_file = panther / "Unattend.xml"

    answer_file.write_text("<unattend><ComputerName>PC</ComputerName></unattend>")
    plain = []
    files._check_unattend_files(plain)
    assert _one(plain, "FILE-005").severity is Severity.MEDIUM

    answer_file.write_text("<unattend><AdministratorPassword><Value>hunter2</Value></AdministratorPassword></unattend>")
    with_secret = []
    files._check_unattend_files(with_secret)
    assert _one(with_secret, "FILE-005").severity is Severity.HIGH


def test_powershell_string_array_escapes_quotes():
    assert host.ps_string_array([r"C:\a b\h.txt", "C:\\o'brien\\h.txt"]) == (
        r"@('C:\a b\h.txt','C:\o''brien\h.txt')"
    )


# --- everything else --------------------------------------------------------

def test_cve_module_says_windows_is_out_of_scope(as_windows):
    as_windows(cve)
    findings = _run(cve)
    assert _ids(findings) == {"CVE-007"}


def test_unsupported_platform_is_called_out(monkeypatch):
    monkeypatch.setattr(engine, "IS_SUPPORTED", False)
    report = asyncio.run(engine.run_audit(modules=["nothing-runs"], skip_cve=True))
    assert _one(report.findings, "SYS-000").severity is Severity.INFO


@pytest.mark.parametrize("value, expected", [(True, True), ("False", False), (1, True), ("Enabled", True), ("?", None)])
def test_to_bool(value, expected):
    assert to_bool(value) is expected


@pytest.mark.parametrize("value, expected", [("5", 5), (5, 5), (None, None), ("x", None)])
def test_to_int(value, expected):
    assert to_int(value) == expected


def test_zero_failed_logons_without_rights_is_reported_as_unreadable(as_windows, monkeypatch):
    as_windows(auth)
    patch(monkeypatch, auth, "powershell_json", _answers({"Get-WinEvent": [{"Count": 0}]}))

    patch(monkeypatch, auth, "is_admin", lambda: False)
    denied = []
    auth._check_failed_logins(denied)
    assert _one(denied, "AUTH-008").title == "Cannot read authentication logs"

    patch(monkeypatch, auth, "is_admin", lambda: True)
    genuinely_quiet = []
    auth._check_failed_logins(genuinely_quiet)
    assert genuinely_quiet == []


# --- autostart and injected code --------------------------------------------

def _registry(mapping: dict):
    """A registry_values stub keyed by the subkey being read."""
    def fake(root, subkey):
        return mapping.get(f"{root}\\{subkey}", {})
    return fake


def test_run_keys_and_startup_folders_are_read(as_windows, monkeypatch):
    as_windows(system)
    patch(monkeypatch, system, "registry_values", _registry({
        r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run": {
            "SecurityHealth": r"%windir%\system32\SecurityHealthSystray.exe",
        },
        r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run": {
            "Updater": r"C:\Users\Public\update.exe",
        },
    }))
    patch(monkeypatch, system, "_windows_startup_folders", lambda: [])

    entries = system._autostart_entries()
    assert len(entries) == 2
    assert system._from_temporary_location(entries)[0]["name"] == "Updater"


def test_appinit_dlls_only_count_when_they_are_switched_on(as_windows, monkeypatch):
    """AppInit_DLLs with LoadAppInit_DLLs off is a value Windows ignores."""
    as_windows(system)

    def registry(root, subkey, name, *, load="0"):
        return {"AppInit_DLLs": r"C:\ProgramData\hook.dll", "LoadAppInit_DLLs": load}.get(name)

    patch(monkeypatch, system, "registry_value", lambda r, s, n: registry(r, s, n, load=0))
    findings = []
    system._check_injected_code(findings)
    assert findings == []

    patch(monkeypatch, system, "registry_value", lambda r, s, n: registry(r, s, n, load=1))
    findings = []
    system._check_injected_code(findings)
    assert _one(findings, "SYS-019").severity is Severity.HIGH
    assert "hook.dll" in findings[0].details["entries"][0]


def test_winlogon_deviates_from_what_windows_ships(as_windows, monkeypatch):
    as_windows(system)
    values = {
        "Shell": "explorer.exe, C:\\ProgramData\\x.exe",
        "Userinit": "C:\\Windows\\system32\\userinit.exe,",
        "LoadAppInit_DLLs": 0,
        "AppInit_DLLs": "",
    }
    patch(monkeypatch, system, "registry_value", lambda r, s, n: values.get(n))

    findings = []
    system._check_injected_code(findings)
    entries = _one(findings, "SYS-019").details["entries"]
    assert entries == ["Shell: C:\\ProgramData\\x.exe"]


def test_a_stock_winlogon_says_nothing(as_windows, monkeypatch):
    as_windows(system)
    values = {"Shell": "explorer.exe", "Userinit": "C:\\Windows\\system32\\userinit.exe,",
              "LoadAppInit_DLLs": 0, "AppInit_DLLs": ""}
    patch(monkeypatch, system, "registry_value", lambda r, s, n: values.get(n))

    findings = []
    system._check_injected_code(findings)
    assert findings == []


def test_windows_sshd_config_is_read_from_program_data(as_windows, monkeypatch, tmp_path):
    as_windows(auth)
    ssh_dir = tmp_path / "ssh"
    ssh_dir.mkdir()
    (ssh_dir / "sshd_config").write_text("PermitRootLogin yes\nPasswordAuthentication yes\n", encoding="utf-8")
    monkeypatch.setenv("ProgramData", str(tmp_path))

    settings, source, resolved = auth._sshd_settings()
    assert settings["permitrootlogin"] == "yes"
    assert resolved is False  # there is no sshd -T on Windows
    assert source.endswith("sshd_config")


# --- hardening ---------------------------------------------------------------

def _reg(values: dict):
    """A registry_value stub keyed by "subkey\\name", answering None otherwise."""
    def fake(root, subkey, name):
        return values.get(f"{subkey}\\{name}")
    return fake


@pytest.mark.parametrize("values, enabled", [
    ({}, False),                                                        # feature removed
    ({f"{hardening.SMB1_KEY}\\SMB1": 0}, False),                        # switched off in the server
    ({f"{hardening.SMB1_DRIVER_KEY}\\Start": 4}, False),                # driver disabled
    ({f"{hardening.SMB1_DRIVER_KEY}\\Start": 2}, True),                 # driver loads at boot
    ({f"{hardening.SMB1_KEY}\\SMB1": 1,
      f"{hardening.SMB1_DRIVER_KEY}\\Start": 2}, True),
])
def test_smb1_state(as_windows, monkeypatch, values, enabled):
    as_windows(hardening)
    patch(monkeypatch, hardening, "registry_value", _reg(values))
    assert hardening._smb1_enabled() is enabled


def test_llmnr_is_on_when_nothing_has_said_otherwise(as_windows, monkeypatch):
    """Absence is the risky state here: no policy value means multicast is on."""
    as_windows(hardening)
    patch(monkeypatch, hardening, "registry_value", _reg({f"{hardening.SMB1_KEY}\\SMB1": 0}))

    findings = []
    hardening._check_legacy_protocols(findings)
    assert [p["protocol"] for p in _one(findings, "HARD-005").details["protocols"]] == ["LLMNR"]


def test_llmnr_switched_off_by_policy(as_windows, monkeypatch):
    as_windows(hardening)
    patch(monkeypatch, hardening, "registry_value", _reg({
        f"{hardening.SMB1_KEY}\\SMB1": 0,
        f"{hardening.DNSCLIENT_POLICY_KEY}\\EnableMulticast": 0,
    }))
    findings = []
    hardening._check_legacy_protocols(findings)
    assert findings == []


def test_wdigest_raises_the_level(as_windows, monkeypatch):
    as_windows(hardening)
    patch(monkeypatch, hardening, "_credential_guard_running", lambda: True)
    patch(monkeypatch, hardening, "registry_value", _reg({
        f"{hardening.WDIGEST_KEY}\\UseLogonCredential": 1,
        f"{hardening.LSA_KEY}\\RunAsPPL": 1,
    }))

    findings = []
    hardening._check_credential_protection(findings)
    finding = _one(findings, "HARD-006")
    assert finding.severity is Severity.HIGH
    assert [w["setting"] for w in finding.details["weaknesses"]] == ["WDigest UseLogonCredential"]


def test_lsa_protection_missing_is_medium(as_windows, monkeypatch):
    as_windows(hardening)
    patch(monkeypatch, hardening, "_credential_guard_running", lambda: True)
    patch(monkeypatch, hardening, "registry_value", _reg({}))

    findings = []
    hardening._check_credential_protection(findings)
    assert _one(findings, "HARD-006").severity is Severity.MEDIUM


def test_credential_guard_that_could_not_be_read_is_not_reported_as_off(as_windows, monkeypatch):
    """None means the question was not answered, which is not the same as no."""
    as_windows(hardening)
    patch(monkeypatch, hardening, "_credential_guard_running", lambda: None)
    patch(monkeypatch, hardening, "registry_value", _reg({f"{hardening.LSA_KEY}\\RunAsPPL": 2}))

    findings = []
    hardening._check_credential_protection(findings)
    assert findings == []


def test_credential_guard_reads_the_running_services(as_windows, monkeypatch):
    as_windows(hardening)
    patch(monkeypatch, hardening, "powershell_json",
                        _answers({"Win32_DeviceGuard": [{"SecurityServicesRunning": [1, 2]}]}))
    assert hardening._credential_guard_running() is True

    patch(monkeypatch, hardening, "powershell_json",
                        _answers({"Win32_DeviceGuard": [{"SecurityServicesRunning": [2]}]}))
    assert hardening._credential_guard_running() is False

    patch(monkeypatch, hardening, "powershell_json", _answers({}))
    assert hardening._credential_guard_running() is None


def test_secure_boot_from_the_registry(as_windows, monkeypatch):
    as_windows(hardening)
    patch(monkeypatch, hardening, "registry_value",
                        _reg({f"{hardening.SECUREBOOT_KEY}\\UEFISecureBootEnabled": 0}))
    findings = []
    hardening._check_secure_boot(findings)
    assert _one(findings, "HARD-007").severity is Severity.MEDIUM

    patch(monkeypatch, hardening, "registry_value",
                        _reg({f"{hardening.SECUREBOOT_KEY}\\UEFISecureBootEnabled": 1}))
    findings = []
    hardening._check_secure_boot(findings)
    assert findings == []


def test_script_block_logging(as_windows, monkeypatch):
    as_windows(hardening)
    patch(monkeypatch, hardening, "registry_value", _reg({}))
    findings = []
    hardening._check_command_logging(findings)
    assert _one(findings, "HARD-008").severity is Severity.LOW

    patch(monkeypatch, hardening, "registry_value",
                        _reg({f"{hardening.SCRIPTBLOCK_KEY}\\EnableScriptBlockLogging": 1}))
    findings = []
    hardening._check_command_logging(findings)
    assert findings == []


# --- secrets ----------------------------------------------------------------
#
# Windows has no mode bits, so every question this module asks about who can
# read a file is answered by one PowerShell call over a list of paths. That
# list is the only thing here that grows with the machine.

def test_a_long_path_list_is_split_across_calls(as_windows, monkeypatch):
    """One command line over the length Windows accepts comes back empty.

    Empty is indistinguishable from "no path was readable by anyone", so an
    overflow would turn a home directory full of world-readable keys into a
    clean result.
    """
    as_windows(secrets)
    paths = [Path(rf"C:\Users\someone\projects\repository-{i:04d}\.env") for i in range(400)]

    calls = []

    def fake(array, rights, **kwargs):
        calls.append(array)
        # Answer for the first path in each batch, so the union is checkable.
        first = array.split("','")[0].strip("@('")
        return [{"Path": first, "Identity": "Everyone", "Rights": "Read"}]

    patch(monkeypatch, secrets, "weak_acl_entries", fake)
    readable = secrets._windows_readable_by_anyone(paths)

    assert len(calls) > 1, "the list went out in one piece"
    assert all(len(array) <= host.PS_ARRAY_BUDGET for array in calls)
    # One answer per batch, and every batch was asked.
    assert len(readable) == len(calls)


def test_nothing_to_ask_about_asks_nothing(as_windows, monkeypatch):
    as_windows(secrets)
    patch(monkeypatch, secrets, "weak_acl_entries",
                        lambda *a, **k: pytest.fail("called with no paths"))
    assert secrets._windows_readable_by_anyone([]) == set()


def test_mode_bits_are_not_the_question_on_windows(as_windows, tmp_path):
    """A 0644 on a Windows path means nothing, and must not be read as an answer."""
    as_windows(secrets)
    path = tmp_path / "id_ed25519"
    path.write_text("x", encoding="utf-8")
    path.chmod(0o644)
    assert secrets._readable_by_others(path) is False


def test_a_private_key_is_reported_from_its_acl(as_windows, monkeypatch, tmp_path):
    as_windows(secrets)
    ssh = tmp_path / "someone" / ".ssh"
    ssh.mkdir(parents=True)
    key = ssh / "id_ed25519"
    key.write_text(
        "-----BEGIN OPENSSH PRIVATE KEY-----\n"
        + __import__("base64").b64encode(
            secrets.OPENSSH_MAGIC + (10).to_bytes(4, "big") + b"aes256-ctr" + b"\x00" * 48
        ).decode()
        + "\n-----END OPENSSH PRIVATE KEY-----\n",
        encoding="utf-8",
    )

    patch(monkeypatch, secrets, "user_homes", lambda: [tmp_path / "someone"])
    patch(monkeypatch, secrets, "_windows_readable_by_anyone", lambda paths: {str(key)})

    findings = []
    secrets._check_private_keys(findings)
    # Encrypted, so not SEC-001; readable by everyone, so SEC-002.
    assert _ids(findings) == {"SEC-002"}
    assert _one(findings, "SEC-002").details["keys"][0]["path"] == str(key)


def test_a_credential_file_under_a_windows_profile(as_windows, monkeypatch, tmp_path):
    as_windows(secrets)
    home = tmp_path / "someone"
    (home / ".aws").mkdir(parents=True)
    credentials = home / ".aws" / "credentials"
    credentials.write_text("[default]\n", encoding="utf-8")

    patch(monkeypatch, secrets, "user_homes", lambda: [home])
    patch(monkeypatch, secrets, "_windows_readable_by_anyone", lambda paths: {str(credentials)})

    findings = {f.id: f for f in _collect_secrets(secrets._check_credential_files)}
    assert findings["SEC-004"].details["count"] == 1
    assert findings["SEC-003"].details["files"][0]["path"] == str(credentials)


def test_powershell_history_is_where_the_secrets_are(as_windows, monkeypatch, tmp_path):
    """None of the POSIX history names exist on Windows, and finding none of
    them would read as a machine where nobody has ever typed a password."""
    as_windows(secrets)
    home = tmp_path / "someone"
    history = home / "AppData" / "Roaming" / "Microsoft" / "Windows" / "PowerShell" / "PSReadLine"
    history.mkdir(parents=True)
    (history / "ConsoleHost_history.txt").write_text(
        "Get-Process\n$env:AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY\n",
        encoding="utf-8",
    )

    patch(monkeypatch, secrets, "user_homes", lambda: [home])
    findings = _collect_secrets(secrets._check_history_contents)
    assert [f.id for f in findings] == ["SEC-005"]
    assert findings[0].details["matches"][0]["line"] == 2
    # And still nothing of what was on the line.
    assert "wJalrXUtnFEMIK" not in repr(findings[0].to_dict())


def _collect_secrets(check):
    findings = []
    check(findings)
    return findings


def test_bitlocker_that_did_not_answer_is_not_an_encrypted_disk(as_windows, monkeypatch):
    as_windows(system)
    patch(monkeypatch, system, "powershell_json", _answers({}))

    findings = []
    system._check_disk_encryption(findings)
    assert _one(findings, "SYS-015").severity is Severity.INFO
    assert "could not" in _one(findings, "SYS-015").description.lower()


def test_bitlocker_off_on_the_system_drive(as_windows, monkeypatch):
    as_windows(system)
    monkeypatch.setenv("SystemDrive", "C:")
    patch(monkeypatch, system, "powershell_json", _answers({"Win32_EncryptableVolume": [
        {"DriveLetter": "C:", "ProtectionStatus": 0},
        {"DriveLetter": "D:", "ProtectionStatus": 1},
    ]}))

    findings = []
    system._check_disk_encryption(findings)
    assert _one(findings, "SYS-015").severity is Severity.MEDIUM
    assert _one(findings, "SYS-015").details["drive"] == "C:"


def test_a_password_policy_that_did_not_answer_is_not_a_good_one(as_windows, monkeypatch):
    """The WinNT provider answers without admin, so silence means it failed."""
    as_windows(auth)
    patch(monkeypatch, auth, "powershell_json", _answers({}))

    findings = []
    auth._check_windows_password_policy(findings)
    assert [f.id for f in findings] == ["AUTH-022"]
    assert findings[0].severity is Severity.INFO


def test_windows_password_policy_weaknesses(as_windows, monkeypatch):
    as_windows(auth)
    patch(monkeypatch, auth, "powershell_json", _answers({"WinNT": [
        {"MinPasswordLength": 4, "MaxPasswordAge": 0, "PasswordHistoryLength": 0,
         "LockoutThreshold": 0},
    ]}))

    findings = []
    auth._check_windows_password_policy(findings)
    finding = _one(findings, "AUTH-011")
    assert finding.severity is Severity.MEDIUM
    assert len(finding.details["issues"]) == 2


def test_powershell_history_acl_query_is_batched(as_windows, monkeypatch, tmp_path):
    """This branch called a helper that had moved, so it raised on every Windows run."""
    as_windows(files)
    profile = tmp_path / "alice"
    history = profile / files.POWERSHELL_HISTORY
    history.parent.mkdir(parents=True)
    history.write_text("Get-Process\n", encoding="utf-8")

    patch(monkeypatch, files, "_windows_user_profiles", lambda: [profile])
    patch(monkeypatch, files, "_weak_acl_entries",
                        lambda array, rights, **kw: [{"Path": str(history), "Identity": "Everyone"}])

    findings = []
    files._check_history_files(findings)
    assert _one(findings, "FILE-004").severity is Severity.MEDIUM


# --- containers -------------------------------------------------------------
#
# Most of this module is POSIX: there is no unix socket to stat and no group
# database to read. What does run on Windows is the part that asks the docker
# CLI what is running, and Docker Desktop is common enough that it runs often.

def test_the_posix_half_stays_quiet_on_windows(as_windows, monkeypatch, tmp_path):
    as_windows(containers)
    socket_path = tmp_path / "docker.sock"
    socket_path.write_text("", encoding="utf-8")
    patch(monkeypatch, containers, "_sockets", lambda: [socket_path])

    for check in (containers._check_socket, containers._check_privileged_groups,
                  containers._check_daemon_exposure):
        findings = []
        check(findings)
        assert findings == [], check.__name__


def test_containers_are_still_inspected_on_windows(as_windows, monkeypatch):
    as_windows(containers)
    running = [{
        "Name": "/agent",
        "Config": {"Image": "vendor/agent:2.1"},
        "HostConfig": {"Privileged": True, "NetworkMode": "default"},
    }]
    patch(monkeypatch, containers, "_containers", lambda: (running, True))

    findings = {f.id: f for f in _run_checks(containers._check_containers)}
    assert findings["CONT-003"].severity is Severity.HIGH
    assert findings["CONT-005"].details["count"] == 1


def test_a_windows_bind_mount_of_the_pipe_is_not_a_unix_socket(as_windows, monkeypatch):
    """The named pipe is not a path ending in docker.sock, and must not be read as one."""
    as_windows(containers)
    container = {
        "Name": "/build",
        "Config": {"Image": "builder"},
        "HostConfig": {"Binds": [r"\\.\pipe\docker_engine:\\.\pipe\docker_engine"]},
    }
    assert containers._host_access(container) == []


def test_docker_that_is_not_installed_reports_nothing(as_windows, monkeypatch):
    as_windows(containers)
    patch(monkeypatch, containers, "_run_status", lambda cmd, **kw: ("", False))
    assert containers._containers() == ([], False)

    findings = []
    containers._check_containers(findings)
    assert findings == []


def _run_checks(check):
    findings = []
    check(findings)
    return findings
