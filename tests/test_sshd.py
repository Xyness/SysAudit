"""Tests for reading the ssh daemon's configuration.

Elsewhere the tool checks sshd_config's permissions. These are about what it
says, which is the part that decides whether the machine can be logged into
from the other side of the world with a guessable password.
"""

from pathlib import Path

from sysaudit.models import Severity
from sysaudit.modules import auth
from tests.conftest import patch


def _write(tmp_path: Path, name: str, body: str) -> Path:
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(body, encoding="utf-8")
    return path


def test_dump_parsing():
    settings = auth._parse_sshd_dump("permitrootlogin yes\nport 22\nport 2222\n")
    assert settings["permitrootlogin"] == "yes"
    # A repeated key is how sshd -T prints a list.
    assert settings["port"] == "22,2222"


def test_a_match_block_is_not_the_global_configuration(tmp_path):
    """Under a Match, a setting applies to some users. Reading it as global lies."""
    path = _write(tmp_path, "sshd_config", (
        "PermitRootLogin no\n"
        "Match User deploy\n"
        "    PasswordAuthentication yes\n"
        "    PermitRootLogin yes\n"
    ))
    settings = auth._parse_sshd_file(path)
    assert settings["permitrootlogin"] == "no"
    assert "passwordauthentication" not in settings


def test_comments_and_equals_signs(tmp_path):
    path = _write(tmp_path, "sshd_config", (
        "# PermitRootLogin yes\n"
        "PasswordAuthentication=no   # inline\n"
        "\n"
    ))
    settings = auth._parse_sshd_file(path)
    assert settings == {"passwordauthentication": "no"}


def test_the_first_value_wins_which_is_what_sshd_does(tmp_path):
    """Include is processed where it appears, and sshd keeps the first value.

    A cloud image puts the include at the top precisely so the drop-in beats
    what the distribution shipped underneath it.
    """
    _write(tmp_path, "sshd_config.d/10-cloud.conf", "PasswordAuthentication no\nPermitRootLogin prohibit-password\n")
    path = _write(tmp_path, "sshd_config", (
        "Include sshd_config.d/*.conf\n"
        "PermitRootLogin yes\n"
        "PasswordAuthentication yes\n"
    ))
    settings = auth._parse_sshd_file(path)
    assert settings["permitrootlogin"] == "prohibit-password"
    assert settings["passwordauthentication"] == "no"


def test_an_include_below_a_setting_does_not_win(tmp_path):
    _write(tmp_path, "sshd_config.d/10-cloud.conf", "PermitRootLogin prohibit-password\n")
    path = _write(tmp_path, "sshd_config", "PermitRootLogin yes\nInclude sshd_config.d/*.conf\n")
    assert auth._parse_sshd_file(path)["permitrootlogin"] == "yes"


def test_an_unreadable_file_is_empty_rather_than_an_exception(tmp_path):
    assert auth._parse_sshd_file(tmp_path / "absent") == {}


def test_weak_algorithms():
    settings = {"ciphers": "aes128-ctr,3des-cbc", "macs": "hmac-sha2-256,hmac-md5", "kexalgorithms": "curve25519-sha256"}
    weak = auth._weak_algorithms(settings)
    assert weak == ["ciphers: 3des-cbc", "macs: hmac-md5"]

    modern = {"ciphers": "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
              "macs": "hmac-sha2-512-etm@openssh.com", "kexalgorithms": "sntrup761x25519-sha512@openssh.com"}
    assert auth._weak_algorithms(modern) == []


def _findings_for(monkeypatch, dump: str, resolved: bool = True):
    patch(monkeypatch, auth, "_sshd_settings",
          lambda: (auth._parse_sshd_dump(dump), "sshd -T", resolved))
    findings = []
    auth._check_sshd_config(findings)
    return {f.id: f for f in findings}


def test_root_login_with_a_password_is_critical(monkeypatch):
    """Both halves together is the whole path in, with nothing else in between."""
    found = _findings_for(monkeypatch, "permitrootlogin yes\npasswordauthentication yes")
    assert found["AUTH-015"].severity is Severity.CRITICAL

    found = _findings_for(monkeypatch, "permitrootlogin yes\npasswordauthentication no")
    assert found["AUTH-015"].severity is Severity.HIGH


def test_prohibit_password_is_not_a_finding(monkeypatch):
    found = _findings_for(monkeypatch, "permitrootlogin prohibit-password\npasswordauthentication no")
    assert "AUTH-015" not in found
    assert "AUTH-017" not in found


def test_empty_passwords(monkeypatch):
    found = _findings_for(monkeypatch, "permitemptypasswords yes")
    assert found["AUTH-016"].severity is Severity.CRITICAL


def test_settings_that_each_remove_a_barrier(monkeypatch):
    found = _findings_for(monkeypatch, "usepam no\nmaxauthtries 10\nx11forwarding yes")
    listed = found["AUTH-019"].details["settings"]
    assert len(listed) == 3
    assert any("maxauthtries 10" in item for item in listed)


def test_a_sane_default_configuration_says_nothing(monkeypatch):
    found = _findings_for(monkeypatch, (
        "permitrootlogin prohibit-password\npasswordauthentication no\n"
        "permitemptypasswords no\nusepam yes\nmaxauthtries 6\nx11forwarding no\n"
    ))
    assert found == {}


def test_no_ssh_server_is_not_a_finding(monkeypatch):
    patch(monkeypatch, auth, "_sshd_settings", lambda: ({}, "", False))
    findings = []
    auth._check_sshd_config(findings)
    assert findings == []


def test_reading_the_file_instead_of_the_daemon_says_so(monkeypatch):
    """A file that does not mention PasswordAuthentication and one that turns
    it off read the same from here, and behave the opposite way."""
    found = _findings_for(monkeypatch, "permitrootlogin no", resolved=False)
    assert found["AUTH-020"].severity is Severity.INFO
    assert "AUTH-020" not in _findings_for(monkeypatch, "permitrootlogin no", resolved=True)
