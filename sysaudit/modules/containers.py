"""Containers, and the ways one of them is the whole machine.

The reason this is its own module rather than a few checks in `system` is that
the boundary it is about does not exist anywhere else in the tool. Everything
else asks what a user on this machine can reach. This asks what something
inside a container can reach, and the honest answer on a default installation
is more than most people expect: access to the docker socket is root on the
host, not root in a container, and it takes one command to prove it.

Nothing here fires on a machine without a container runtime. That is not a
clean result and it is not reported as one — there is simply nothing to look at.
"""

from __future__ import annotations

import asyncio
import json
import stat
from pathlib import Path

try:
    import grp
except ImportError:
    # Windows has no group database. Importing this module must still work
    # there, because failing here would take the whole tool down rather than
    # one check.
    grp = None

from ..host import (
    IS_LINUX,
    IS_WINDOWS,
    by_platform,
    run_command as _run,
    run_command_status as _run_status,
)
from ..models import Finding, Severity

# What the `sysaudit modules` catalogue prints for this module.
SUMMARY = "the docker socket, who can reach it, and what the containers can reach"
PRIVILEGE = "partly"

SOCKET_PATHS = ("/var/run/docker.sock", "/run/docker.sock", "/var/run/podman/podman.sock")

DAEMON_CONFIG = Path("/etc/docker/daemon.json")

# Membership of this group is not a convenience, it is a second root account
# with no password and no sudo log.
PRIVILEGED_GROUPS = ("docker", "lxd", "podman")

# What makes a container something other than a container. Each is a way out,
# and the first two are ways out that need no exploit at all.
HOST_ACCESS = (
    ("privileged", "runs privileged, which drops the restrictions that make it a container"),
    ("docker_socket", "has the docker socket mounted, so it can start a container that owns the host"),
    ("host_root", "has the host's root filesystem mounted"),
    ("host_network", "shares the host's network stack, so 127.0.0.1 inside it is the host"),
    ("host_pid", "shares the host's process table, so it can see and signal host processes"),
)

INSPECT_LIMIT = 60


async def run(findings: list[Finding]) -> None:
    loop = asyncio.get_event_loop()
    await asyncio.gather(
        loop.run_in_executor(None, _check_socket, findings),
        loop.run_in_executor(None, _check_privileged_groups, findings),
        loop.run_in_executor(None, _check_containers, findings),
        loop.run_in_executor(None, _check_daemon_exposure, findings),
    )


# -- the socket -------------------------------------------------------------


def _sockets() -> list[Path]:
    found = []
    for path in SOCKET_PATHS:
        candidate = Path(path)
        try:
            if candidate.exists():
                found.append(candidate)
        except OSError:
            continue
    return found


def _check_socket(findings: list[Finding]) -> None:
    """Who can talk to the daemon, which is the same question as who is root."""
    if IS_WINDOWS:
        return

    exposed = []
    for socket_path in _sockets():
        try:
            info = socket_path.stat()
        except OSError:
            continue

        mode = stat.S_IMODE(info.st_mode)
        group = str(info.st_gid)
        if grp is not None:
            try:
                group = grp.getgrgid(info.st_gid).gr_name
            except (KeyError, OSError):
                pass

        if mode & stat.S_IWOTH:
            exposed.append({"path": str(socket_path), "mode": format(mode, "04o"),
                            "reachable_by": "every account on this machine"})
        elif mode & stat.S_IWGRP and info.st_gid != 0:
            exposed.append({"path": str(socket_path), "mode": format(mode, "04o"),
                            "reachable_by": f"anyone in the {group} group"})

    if not exposed:
        return

    world = any(e["reachable_by"].startswith("every") for e in exposed)
    findings.append(Finding(
        id="CONT-001",
        title="The container socket is reachable by more than root",
        description=(
            f"{len(exposed)} container socket(s) can be written to by somebody other than root. "
            "Talking to that socket is root on this machine, not root in a container."
        ),
        severity=Severity.CRITICAL if world else Severity.HIGH,
        recommendation="Take write access back, and treat whoever had it as having been root.",
        steps=[
            'The socket is the daemon\'s API, the daemon runs as root, and it will mount any path on the host into a container for anybody who asks. There is no privilege boundary between "can write to this socket" and "is root here".',
            'A world-writable socket is the same statement about every account on the machine, including the ones that exist for services rather than for people.',
            'The fix is the permission. The question afterwards is what had that access and what it did with it, since none of it went through sudo and none of it is in a log that says so.',
            'If something genuinely needs to drive the daemon, give it a socket-activated proxy that allows the calls it needs, rather than the socket itself.',
        ],
        commands=by_platform(
            linux=[
                'ls -l /var/run/docker.sock',
                'sudo chmod 660 /var/run/docker.sock',
                'sudo chown root:docker /var/run/docker.sock',
            ],
        ),
        details={"sockets": exposed},
        references=["ATT&CK T1610 Deploy Container", "ATT&CK T1611 Escape to Host"],
        module="containers",
    ))


def _check_privileged_groups(findings: list[Finding]) -> None:
    """Groups whose membership is root by another name."""
    if IS_WINDOWS or grp is None or not _sockets():
        return

    members = []
    for name in PRIVILEGED_GROUPS:
        try:
            group = grp.getgrnam(name)
        except (KeyError, OSError):
            continue
        people = [m for m in group.gr_mem if m != "root"]
        if people:
            members.append({"group": name, "members": sorted(people)})

    if not members:
        return

    total = sum(len(entry["members"]) for entry in members)
    findings.append(Finding(
        id="CONT-002",
        title="Accounts that are root by way of the container group",
        description=(
            f"{total} account(s) are in a group that can drive the container daemon. Each of them "
            "can become root on this machine with one command, without a password and without "
            "leaving a sudo entry behind."
        ),
        severity=Severity.HIGH,
        recommendation="Treat this list as the list of administrators, or take people off it.",
        steps=[
            'This is not a criticism of the setup, it is a statement about what the setup means. Anyone in this group can mount the host filesystem into a container and write to it as root.',
            'So the list should be the same as the list of people you would give sudo to. Where it is longer, that difference is the finding.',
            'It also matters that this route leaves no trace: sudo writes down who elevated and when, and this does not.',
            'For an account that needs to build or run containers rather than administer the machine, rootless podman does the same job without the group.',
        ],
        commands=by_platform(
            linux=[
                'getent group docker',
                'sudo gpasswd -d <user> docker',
                'podman info      # the rootless alternative, if it is installed',
            ],
        ),
        details={"groups": members},
        references=["ATT&CK T1611 Escape to Host"],
        module="containers",
    ))


# -- the containers ---------------------------------------------------------


def _containers() -> tuple[list[dict], bool]:
    """Running containers as the runtime describes them, and whether it answered."""
    ids, finished = _run_status(["docker", "ps", "-q"], timeout=20)
    if not finished:
        return [], False
    if not ids.strip():
        return [], True

    output, finished = _run_status(
        ["docker", "inspect", *ids.split()[:INSPECT_LIMIT]], timeout=45,
    )
    if not finished or not output:
        return [], finished

    try:
        data = json.loads(output)
    except ValueError:
        return [], True
    return [row for row in data if isinstance(row, dict)], True


def _host_access(container: dict) -> list[str]:
    """Every way this container reaches past its own boundary."""
    config = container.get("HostConfig") or {}
    reasons = []

    if config.get("Privileged"):
        reasons.append("privileged")

    mounts = config.get("Binds") or []
    for mount in mounts:
        source = str(mount).split(":")[0]
        if source.endswith("docker.sock"):
            reasons.append("docker_socket")
        elif source == "/":
            reasons.append("host_root")

    if str(config.get("NetworkMode", "")).lower() == "host":
        reasons.append("host_network")
    if str(config.get("PidMode", "")).lower() == "host":
        reasons.append("host_pid")

    return list(dict.fromkeys(reasons))


def _check_containers(findings: list[Finding]) -> None:
    containers, answered = _containers()
    if not answered or not containers:
        return

    reasons = {key: text for key, text in HOST_ACCESS}
    escaping = []
    for container in containers:
        found = _host_access(container)
        if found:
            escaping.append({
                "name": str(container.get("Name", "")).lstrip("/"),
                "image": str((container.get("Config") or {}).get("Image", "")),
                "reaches": [reasons[key] for key in found],
            })

    if escaping:
        findings.append(Finding(
            id="CONT-003",
            title="Containers that can reach the host",
            description=(
                f"{len(escaping)} of the {len(containers)} running container(s) have been given "
                "something that takes them past their own boundary. Two of these routes need no "
                "exploit at all, only the access they were started with."
            ),
            severity=Severity.HIGH,
            recommendation="For each one, decide whether it still needs what it was given.",
            steps=[
                'Read the evidence below one container at a time. Each line says what that container reaches and why it matters; they are not the same problem.',
                'Most of these were added to make something work once and never taken back. A monitoring agent that needed the host process table two years ago is the usual shape.',
                'privileged and a mounted docker socket are the two that are not a hardening question: either one is root on this host for anything running in that container.',
                'Where the access is genuinely needed, narrow it. A specific capability is not the same as privileged, and a specific bind mount is not the same as the whole filesystem.',
            ],
            commands=by_platform(
                linux=[
                    'docker ps --format "table {{.Names}}\\t{{.Image}}"',
                    'docker inspect <name> --format "{{.HostConfig.Privileged}} {{.HostConfig.NetworkMode}} {{.HostConfig.Binds}}"',
                ],
                windows=[
                    'docker ps --format "table {{.Names}}\\t{{.Image}}"',
                ],
            ),
            details={"containers": escaping},
            references=["ATT&CK T1611 Escape to Host"],
            module="containers",
        ))

    findings.append(Finding(
        id="CONT-005",
        title="Running containers inventory",
        description=f"{len(containers)} container(s) are running on this machine.",
        severity=Severity.INFO,
        recommendation="Worth knowing what is running, and which image each of them came from.",
        steps=[
            'An image name without a tag, or with :latest, does not say which version is running. That is the thing you will want to know on the day one of them has a CVE against it.',
            'The CVE module does not see inside these. It reads the packages installed on the host, and a container brings its own.',
        ],
        details={
            "count": len(containers),
            "containers": [
                {"name": str(c.get("Name", "")).lstrip("/"),
                 "image": str((c.get("Config") or {}).get("Image", ""))}
                for c in containers[:30]
            ],
        },
        module="containers",
    ))


# -- the daemon ------------------------------------------------------------


def _daemon_tcp_hosts() -> tuple[list[str], bool]:
    """Any TCP address the daemon was told to listen on, and whether TLS was too."""
    hosts: list[str] = []
    tls = False

    try:
        config = json.loads(DAEMON_CONFIG.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError, UnicodeError):
        config = {}

    if isinstance(config, dict):
        hosts += [h for h in (config.get("hosts") or []) if str(h).startswith("tcp://")]
        tls = bool(config.get("tlsverify") or config.get("tls"))

    unit = _run(["systemctl", "cat", "docker.service"], timeout=15)
    for line in unit.splitlines():
        if "ExecStart" not in line:
            continue
        if "--tlsverify" in line:
            tls = True
        parts = line.replace("=", " ").split()
        for index, part in enumerate(parts):
            if part.startswith("tcp://"):
                hosts.append(part)
            elif part in ("-H", "--host") and index + 1 < len(parts) \
                    and parts[index + 1].startswith("tcp://"):
                hosts.append(parts[index + 1])

    return list(dict.fromkeys(hosts)), tls


def _check_daemon_exposure(findings: list[Finding]) -> None:
    """The daemon on a TCP port with nothing in front of it is remote root."""
    if not IS_LINUX or not _sockets():
        return

    hosts, tls = _daemon_tcp_hosts()
    if not hosts:
        return

    reachable = [h for h in hosts if "0.0.0.0" in h or "[::]" in h]

    findings.append(Finding(
        id="CONT-004",
        title="The container daemon accepts connections over the network",
        # One conditional rather than two on the same value: two of them would
        # spell four sentences, and two of the four cannot happen.
        description=(
            f"The daemon is configured to listen on {', '.join(hosts)}. Client certificates are "
            "required, which is what makes that safe."
            if tls else
            f"The daemon is configured to listen on {', '.join(hosts)}, with no client "
            "certificate required. Anyone who can reach that port is root on this machine."
        ),
        severity=Severity.LOW if tls else (Severity.CRITICAL if reachable else Severity.HIGH),
        recommendation=(
            "Keep the certificate requirement, and check who can reach the port."
            if tls else "Take it off the network, or put mutual TLS in front of it."
        ),
        steps=[
            'The daemon API has no authentication of its own. Whatever can open that socket can start a container that mounts the host filesystem, which is root on this machine from anywhere the port is reachable.',
            'The best fix is not to expose it. Where a remote client genuinely needs it, "docker context" over SSH does the same job with authentication that already exists.',
            'If it must be a TCP port, it needs mutual TLS: --tlsverify with a CA, a server certificate and a client certificate. TLS without client verification encrypts the connection and authenticates nobody.',
            'Either way, restrict who can reach the port at the firewall as well. This is the port internet-wide scanners look for by name.',
        ],
        commands=by_platform(
            linux=[
                'systemctl cat docker.service | grep ExecStart',
                'cat /etc/docker/daemon.json',
                'docker context create remote --docker "host=ssh://user@host"',
            ],
        ),
        details={"hosts": hosts, "tls": tls},
        references=["ATT&CK T1610 Deploy Container"],
        module="containers",
    ))
