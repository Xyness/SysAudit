"""Containers, and the ways one of them is the whole machine.

The boundary this module is about does not exist anywhere else in the tool, and
neither does its main claim: access to the container socket is root on the
host. These tests pin down when that claim is made and when it is not.
"""

import json
import stat

import pytest

from sysaudit.models import Severity
from sysaudit.modules import containers
from tests.conftest import patch


def _collect(check):
    findings = []
    check(findings)
    return findings


def _ids(findings):
    return {f.id for f in findings}


def _one(findings, finding_id):
    matches = [f for f in findings if f.id == finding_id]
    assert matches, f"{finding_id} not in {sorted(_ids(findings))}"
    return matches[0]


# -- the socket -------------------------------------------------------------


@pytest.mark.parametrize("mode, gid, expected", [
    (0o660, 0, None),          # root:root, which is the correct state
    (0o660, 999, "high"),      # a group with members can drive the daemon
    (0o666, 0, "critical"),    # every account on the machine can
    (0o600, 999, None),        # group bit off, so the group is not the question
])
def test_socket_permissions(monkeypatch, tmp_path, mode, gid, expected):
    socket_path = tmp_path / "docker.sock"
    socket_path.write_text("", encoding="utf-8")
    socket_path.chmod(mode)

    class _Info:
        st_mode = stat.S_IFSOCK | mode
        st_gid = gid

    patch(monkeypatch, containers, "IS_WINDOWS", False)
    patch(monkeypatch, containers, "_sockets", lambda: [socket_path])
    monkeypatch.setattr(type(socket_path), "stat", lambda self, **kw: _Info())

    findings = _collect(containers._check_socket)
    if expected is None:
        assert findings == []
    else:
        assert _one(findings, "CONT-001").severity.value == expected


def test_no_socket_means_no_container_runtime(monkeypatch):
    """Nothing to look at is not a clean result, and is not reported as one."""
    patch(monkeypatch, containers, "IS_WINDOWS", False)
    patch(monkeypatch, containers, "_sockets", lambda: [])
    assert _collect(containers._check_socket) == []
    assert _collect(containers._check_privileged_groups) == []


def test_the_group_is_the_administrator_list(monkeypatch, tmp_path):
    class _Group:
        def __init__(self, members):
            self.gr_mem = members

    groups = {"docker": _Group(["alice", "root", "ci"])}

    class _Grp:
        @staticmethod
        def getgrnam(name):
            if name not in groups:
                raise KeyError(name)
            return groups[name]

    patch(monkeypatch, containers, "IS_WINDOWS", False)
    patch(monkeypatch, containers, "grp", _Grp)
    patch(monkeypatch, containers, "_sockets", lambda: [tmp_path / "docker.sock"])

    finding = _one(_collect(containers._check_privileged_groups), "CONT-002")
    assert finding.severity is Severity.HIGH
    # root is already root, so it is not the finding.
    assert finding.details["groups"] == [{"group": "docker", "members": ["alice", "ci"]}]
    assert "2 account(s)" in finding.description


def test_an_empty_group_is_not_a_finding(monkeypatch, tmp_path):
    class _Grp:
        @staticmethod
        def getgrnam(name):
            return type("G", (), {"gr_mem": ["root"]})()

    patch(monkeypatch, containers, "IS_WINDOWS", False)
    patch(monkeypatch, containers, "grp", _Grp)
    patch(monkeypatch, containers, "_sockets", lambda: [tmp_path / "docker.sock"])
    assert _collect(containers._check_privileged_groups) == []


def test_a_machine_with_no_group_database(monkeypatch, tmp_path):
    """Windows has none, and importing this module there must still work."""
    patch(monkeypatch, containers, "IS_WINDOWS", False)
    patch(monkeypatch, containers, "grp", None)
    patch(monkeypatch, containers, "_sockets", lambda: [tmp_path / "docker.sock"])
    assert _collect(containers._check_privileged_groups) == []


# -- the containers ---------------------------------------------------------


def _container(name, **host_config):
    return {"Name": f"/{name}", "Config": {"Image": "nginx:1.25"}, "HostConfig": host_config}


@pytest.mark.parametrize("config, expected", [
    ({"Privileged": True}, ["privileged"]),
    ({"Binds": ["/var/run/docker.sock:/var/run/docker.sock"]}, ["docker_socket"]),
    ({"Binds": ["/:/host"]}, ["host_root"]),
    ({"NetworkMode": "host"}, ["host_network"]),
    ({"PidMode": "host"}, ["host_pid"]),
    ({"Binds": ["/etc/app:/config:ro"], "NetworkMode": "bridge"}, []),
    ({}, []),
])
def test_what_counts_as_reaching_the_host(config, expected):
    assert containers._host_access(_container("x", **config)) == expected


def test_several_routes_at_once_are_listed_once_each():
    reaches = containers._host_access(_container(
        "agent", Privileged=True, NetworkMode="host",
        Binds=["/var/run/docker.sock:/sock", "/:/host"]))
    assert reaches == ["privileged", "docker_socket", "host_root", "host_network"]


def test_containers_are_reported_and_inventoried(monkeypatch):
    running = [
        _container("web", NetworkMode="bridge"),
        _container("agent", Privileged=True),
    ]
    patch(monkeypatch, containers, "_containers", lambda: (running, True))

    findings = {f.id: f for f in _collect(containers._check_containers)}
    assert findings["CONT-003"].severity is Severity.HIGH
    assert [c["name"] for c in findings["CONT-003"].details["containers"]] == ["agent"]
    assert findings["CONT-005"].details["count"] == 2


def test_ordinary_containers_get_the_inventory_and_nothing_else(monkeypatch):
    patch(monkeypatch, containers, "_containers",
          lambda: ([_container("web", NetworkMode="bridge")], True))
    assert [f.id for f in _collect(containers._check_containers)] == ["CONT-005"]


def test_a_daemon_that_did_not_answer_is_not_a_machine_without_containers(monkeypatch):
    patch(monkeypatch, containers, "_containers", lambda: ([], False))
    assert _collect(containers._check_containers) == []


def test_inspect_output_that_is_not_json(monkeypatch):
    answers = iter([("abc123\n", True), ("not json at all", True)])
    patch(monkeypatch, containers, "_run_status", lambda cmd, **kw: next(answers))
    assert containers._containers() == ([], True)


# -- the daemon -------------------------------------------------------------


def test_a_daemon_on_a_tcp_port_without_certificates(monkeypatch, tmp_path):
    config = tmp_path / "daemon.json"
    config.write_text(json.dumps({"hosts": ["unix:///var/run/docker.sock",
                                            "tcp://0.0.0.0:2375"]}), encoding="utf-8")

    patch(monkeypatch, containers, "IS_LINUX", True)
    patch(monkeypatch, containers, "DAEMON_CONFIG", config)
    patch(monkeypatch, containers, "_sockets", lambda: [tmp_path / "docker.sock"])
    patch(monkeypatch, containers, "_run", lambda cmd, **kw: "")

    finding = _one(_collect(containers._check_daemon_exposure), "CONT-004")
    assert finding.severity is Severity.CRITICAL
    assert finding.details["hosts"] == ["tcp://0.0.0.0:2375"]
    assert finding.details["tls"] is False


def test_mutual_tls_is_what_makes_it_safe(monkeypatch, tmp_path):
    config = tmp_path / "daemon.json"
    config.write_text(json.dumps({"hosts": ["tcp://0.0.0.0:2376"], "tlsverify": True}),
                      encoding="utf-8")

    patch(monkeypatch, containers, "IS_LINUX", True)
    patch(monkeypatch, containers, "DAEMON_CONFIG", config)
    patch(monkeypatch, containers, "_sockets", lambda: [tmp_path / "docker.sock"])
    patch(monkeypatch, containers, "_run", lambda cmd, **kw: "")

    assert _one(_collect(containers._check_daemon_exposure), "CONT-004").severity is Severity.LOW


def test_a_port_bound_to_one_address_is_worse_than_low_but_not_critical(monkeypatch, tmp_path):
    config = tmp_path / "daemon.json"
    config.write_text(json.dumps({"hosts": ["tcp://10.0.0.5:2375"]}), encoding="utf-8")

    patch(monkeypatch, containers, "IS_LINUX", True)
    patch(monkeypatch, containers, "DAEMON_CONFIG", config)
    patch(monkeypatch, containers, "_sockets", lambda: [tmp_path / "docker.sock"])
    patch(monkeypatch, containers, "_run", lambda cmd, **kw: "")

    assert _one(_collect(containers._check_daemon_exposure), "CONT-004").severity is Severity.HIGH


def test_the_systemd_unit_is_read_as_well(monkeypatch, tmp_path):
    patch(monkeypatch, containers, "IS_LINUX", True)
    patch(monkeypatch, containers, "DAEMON_CONFIG", tmp_path / "absent.json")
    patch(monkeypatch, containers, "_sockets", lambda: [tmp_path / "docker.sock"])
    patch(monkeypatch, containers, "_run",
          lambda cmd, **kw: "ExecStart=/usr/bin/dockerd -H fd:// -H tcp://0.0.0.0:2375\n")

    finding = _one(_collect(containers._check_daemon_exposure), "CONT-004")
    assert finding.details["hosts"] == ["tcp://0.0.0.0:2375"]


def test_a_daemon_on_its_socket_only_says_nothing(monkeypatch, tmp_path):
    patch(monkeypatch, containers, "IS_LINUX", True)
    patch(monkeypatch, containers, "DAEMON_CONFIG", tmp_path / "absent.json")
    patch(monkeypatch, containers, "_sockets", lambda: [tmp_path / "docker.sock"])
    patch(monkeypatch, containers, "_run",
          lambda cmd, **kw: "ExecStart=/usr/bin/dockerd -H fd://\n")

    assert _collect(containers._check_daemon_exposure) == []
