"""Tests for the credentials module.

The property that matters most here is the one about what does not come out:
no value read out of any file may reach the report. The rest is precision,
because a secret scanner that cries wolf gets turned off and then it is not a
secret scanner at all.
"""

import base64

import pytest

from tests.conftest import needs_a_posix_host, patch

from sysaudit.models import Severity
from sysaudit.modules import secrets


# -- private keys ----------------------------------------------------------


def _openssh_key(cipher: bytes) -> str:
    """An OpenSSH private key file whose header names this cipher."""
    blob = secrets.OPENSSH_MAGIC + len(cipher).to_bytes(4, "big") + cipher + b"\x00" * 48
    body = base64.b64encode(blob).decode()
    return ("-----BEGIN OPENSSH PRIVATE KEY-----\n"
            + "\n".join(body[i:i + 70] for i in range(0, len(body), 70))
            + "\n-----END OPENSSH PRIVATE KEY-----\n")


def test_openssh_key_without_a_passphrase(tmp_path):
    """The cipher name is inside the base64, so there is nothing to grep for."""
    path = tmp_path / "id_ed25519"
    path.write_text(_openssh_key(b"none"), encoding="utf-8")
    assert secrets.key_encryption(path) == "none"


def test_openssh_key_with_a_passphrase(tmp_path):
    path = tmp_path / "id_ed25519"
    path.write_text(_openssh_key(b"aes256-ctr"), encoding="utf-8")
    assert secrets.key_encryption(path) == "encrypted"


def test_traditional_pem_key(tmp_path):
    plain = tmp_path / "id_rsa"
    plain.write_text("-----BEGIN RSA PRIVATE KEY-----\nMIIEow==\n-----END RSA PRIVATE KEY-----\n",
                     encoding="utf-8")
    assert secrets.key_encryption(plain) == "none"

    encrypted = tmp_path / "id_rsa_enc"
    encrypted.write_text(
        "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,AB\n\nMIIEow==\n"
        "-----END RSA PRIVATE KEY-----\n", encoding="utf-8")
    assert secrets.key_encryption(encrypted) == "encrypted"


def test_pkcs8_says_so_in_its_own_header(tmp_path):
    path = tmp_path / "key.pem"
    path.write_text("-----BEGIN ENCRYPTED PRIVATE KEY-----\nMIIE\n-----END ENCRYPTED PRIVATE KEY-----\n",
                    encoding="utf-8")
    assert secrets.key_encryption(path) == "encrypted"


def test_things_that_are_not_private_keys(tmp_path):
    for name, body in (("id_rsa.pub", "ssh-ed25519 AAAAC3Nz me@host\n"),
                       ("known_hosts", "github.com ssh-rsa AAAA\n"),
                       ("config", "Host x\n  User me\n")):
        path = tmp_path / name
        path.write_text(body, encoding="utf-8")
        assert secrets.key_encryption(path) is None, name

    assert secrets.key_encryption(tmp_path / "absent") is None


@needs_a_posix_host
def test_unencrypted_key_is_worse_when_others_can_read_it(tmp_path, monkeypatch):
    ssh = tmp_path / "home" / ".ssh"
    ssh.mkdir(parents=True)
    key = ssh / "id_ed25519"
    key.write_text(_openssh_key(b"none"), encoding="utf-8")

    patch(monkeypatch, secrets, "user_homes", lambda: [tmp_path / "home"])
    patch(monkeypatch, secrets, "IS_WINDOWS", False)

    key.chmod(0o600)
    findings = {f.id: f for f in _collect(secrets._check_private_keys)}
    assert findings["SEC-001"].severity is Severity.MEDIUM
    assert "SEC-002" not in findings

    key.chmod(0o644)
    findings = {f.id: f for f in _collect(secrets._check_private_keys)}
    assert findings["SEC-001"].severity is Severity.HIGH
    assert findings["SEC-002"].severity is Severity.HIGH


def _collect(check):
    findings = []
    check(findings)
    return findings


# -- what counts as secret-shaped ------------------------------------------


@pytest.mark.parametrize("name, expected", [
    (".env", True), (".env.production", True), (".env.local", True),
    ("server.pem", True), ("tls.key", True), ("store.p12", True), ("vpn.ovpn", True),
    ("credentials.json", True), ("service-account.json", True),
    # The file that tells you which variables to set is in every repository.
    (".env.example", False), (".env.sample", False), (".env.template", False),
    ("readme.md", False), ("main.py", False), ("key.txt", False), ("monkey.js", False),
])
def test_secret_shaped_names(name, expected):
    assert secrets._looks_like_a_secret(name) is expected


def test_the_walk_stops_at_its_depth(tmp_path):
    deep = tmp_path
    for level in range(8):
        deep = deep / f"level{level}"
        deep.mkdir()
        (deep / ".env").write_text("x", encoding="utf-8")

    found, _ = secrets.walk_for_secrets(tmp_path)
    assert len(found) == secrets.MAX_WALK_DEPTH


def test_the_walk_skips_other_peoples_files(tmp_path):
    (tmp_path / "node_modules" / "pkg").mkdir(parents=True)
    (tmp_path / "node_modules" / "pkg" / "test.pem").write_text("x", encoding="utf-8")
    (tmp_path / "project").mkdir()
    (tmp_path / "project" / ".env").write_text("x", encoding="utf-8")

    found, _ = secrets.walk_for_secrets(tmp_path)
    assert [p.name for p in found] == [".env"]


def test_the_walk_reports_when_it_ran_out_of_budget(tmp_path):
    for index in range(10):
        (tmp_path / f"d{index}").mkdir()

    found, left = secrets.walk_for_secrets(tmp_path, budget=3)
    assert left == 0


def test_an_exhausted_walk_says_so(tmp_path, monkeypatch):
    patch(monkeypatch, secrets, "user_homes", lambda: [tmp_path])
    patch(monkeypatch, secrets, "walk_for_secrets", lambda root, budget: ([], 0))

    findings = _collect(secrets._check_loose_secrets)
    assert [f.id for f in findings] == ["SEC-007"]
    assert findings[0].severity is Severity.INFO


# -- history ---------------------------------------------------------------


@pytest.mark.parametrize("line", [
    "mkdir -p /tmp/build",
    "docker run -p 8080:80 nginx",
    "ss -tlnup",
    "find . -path ./node_modules -prune",
    # The habits this finding is asking for must not be what it reports.
    "export PASSWORD=$SECRET",
    'TOKEN="$GITHUB_TOKEN"',
    'curl -u "$USER:$PASS" https://x',
    "git commit -m 'add token handling'",
    "vim config/secrets.yml",
])
def test_ordinary_commands_are_not_secrets(line):
    assert not [kind for kind, pattern in secrets.HISTORY_PATTERNS if pattern.search(line)]


@pytest.mark.parametrize("line, kind", [
    ("mysql -uroot -phunter2 mydb", "a password on the command line"),
    ("curl --password s3cret https://x", "a password on the command line"),
    ("export AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY", "a secret assigned to a variable"),
    ("DB_PASSWORD=hunter2 ./run.sh", "a secret assigned to a variable"),
    ("aws configure set aws_access_key_id AKIAIOSFODNN7EXAMPLE", "an AWS access key id"),
    ("curl -u admin:letmein https://api.example.com", "a curl login"),
    ("git clone https://u:ghp_abcdefghijklmnopqrstuvwxyz012345@github.com/x/y", "a GitHub token"),
    ("psql postgres://user:hunter2@db.example.com/app", "credentials in a URL"),
])
def test_secrets_that_should_be_caught(line, kind):
    matched = [k for k, pattern in secrets.HISTORY_PATTERNS if pattern.search(line)]
    assert kind in matched, matched


def test_the_history_finding_carries_no_line_content(tmp_path, monkeypatch):
    """The whole reason this is a finding is that the value is written down once."""
    home = tmp_path / "home"
    home.mkdir()
    (home / ".bash_history").write_text(
        "ls -la\nmysql -uroot -phunter2 app\ncd /tmp\n", encoding="utf-8")
    patch(monkeypatch, secrets, "user_homes", lambda: [home])

    findings = _collect(secrets._check_history_contents)
    assert len(findings) == 1

    payload = repr(findings[0].to_dict())
    assert "hunter2" not in payload
    assert "-phunter2" not in payload
    assert findings[0].details["matches"] == [
        {"path": str(home / ".bash_history"), "line": 2, "looks_like": "a password on the command line"},
    ]


def test_a_clean_history_is_not_a_finding(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    (home / ".bash_history").write_text("ls\ncd /tmp\ngit status\n", encoding="utf-8")
    patch(monkeypatch, secrets, "user_homes", lambda: [home])
    assert _collect(secrets._check_history_contents) == []


# -- credential files ------------------------------------------------------


@needs_a_posix_host
def test_credential_files_are_inventoried_and_screened(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".aws").mkdir(parents=True)
    (home / ".aws" / "credentials").write_text("[default]\n", encoding="utf-8")
    (home / ".aws" / "credentials").chmod(0o644)
    (home / ".netrc").write_text("machine x\n", encoding="utf-8")
    (home / ".netrc").chmod(0o600)

    patch(monkeypatch, secrets, "user_homes", lambda: [home])
    patch(monkeypatch, secrets, "IS_WINDOWS", False)

    findings = {f.id: f for f in _collect(secrets._check_credential_files)}
    assert findings["SEC-004"].details["count"] == 2
    assert [entry["path"] for entry in findings["SEC-003"].details["files"]] == [
        str(home / ".aws" / "credentials")
    ]


def test_no_credential_files_is_no_finding(tmp_path, monkeypatch):
    patch(monkeypatch, secrets, "user_homes", lambda: [tmp_path])
    assert _collect(secrets._check_credential_files) == []
