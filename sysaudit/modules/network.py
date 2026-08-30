"""Listening sockets, firewall state, live connections, interfaces."""

from __future__ import annotations

import asyncio
import socket

import psutil

from .. import config
from ..host import (
    IS_LINUX,
    IS_MACOS,
    IS_WINDOWS,
    by_platform,
    elevation_hint,
    powershell_json,
    registry_value,
    run_command as _run,
    to_bool,
    to_int,
)
from ..models import Finding, Severity

# What the `sysaudit modules` catalogue prints for this module.
SUMMARY = "listening sockets, firewall state, live connections, interfaces"
PRIVILEGE = "partly"

# Bound to 0.0.0.0 these are usually deliberate, so don't flag them as exposed.
# The set is the "default" profile's, and the config file or --profile replaces
# it: a laptop answering on 22 is a different sentence from a server doing it.

WILDCARD_ADDRESSES = ("*", "0.0.0.0", "[::]", "::")

# Nothing here is proof of anything on its own, but they're worth a look.
SUSPICIOUS_PORTS = {
    4444: "Metasploit default",
    1337: "Common backdoor port",
    31337: "Back Orifice",
    6667: "IRC (often used by botnets)",
    6697: "IRC SSL",
    9050: "Tor SOCKS proxy",
    9051: "Tor control",
}

# A stock Windows listens on every one of these on all interfaces, out of the
# box, forever. Reporting them one by one as "exposed" would bury the ports that
# actually say something about this particular machine, so they get one finding
# between them.
WINDOWS_MANAGEMENT_PORTS = {
    135: "RPC endpoint mapper",
    137: "NetBIOS name service",
    138: "NetBIOS datagram",
    139: "NetBIOS session",
    445: "SMB",
    5985: "WinRM over HTTP",
    5986: "WinRM over HTTPS",
}

# RPC hands out ports from this range at boot. There are always a dozen of them
# and they mean nothing on their own.
WINDOWS_DYNAMIC_PORT_FLOOR = 49152

RDP_PORT = 3389

FIREWALL_PROFILE_KEYS = {
    "Domain": r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile",
    "Private": r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile",
    "Public": r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile",
}


async def run(findings: list[Finding]) -> None:
    loop = asyncio.get_event_loop()
    await asyncio.gather(
        loop.run_in_executor(None, _check_listening_ports, findings),
        loop.run_in_executor(None, _check_firewall, findings),
        loop.run_in_executor(None, _check_active_connections, findings),
        loop.run_in_executor(None, _check_interfaces, findings),
    )


def _parse_ss_output(output: str) -> list[dict]:
    ports = []
    for line in output.splitlines()[1:]:
        parts = line.split()
        if len(parts) < 5:
            continue
        local_addr = parts[4] if len(parts) > 4 else ""
        process = parts[-1] if "users:" in parts[-1] else ""

        if ":" in local_addr:
            port_str = local_addr.rsplit(":", 1)[-1]
            try:
                port = int(port_str)
                addr = local_addr.rsplit(":", 1)[0]
                ports.append({"port": port, "address": addr, "process": process, "raw": line.strip()})
            except ValueError:
                pass
    return ports


def _parse_netstat_output(output: str) -> list[dict]:
    ports = []
    for line in output.splitlines():
        if "LISTEN" not in line:
            continue
        parts = line.split()
        if len(parts) < 4:
            continue
        local_addr = parts[3]
        if "." in local_addr:
            port_str = local_addr.rsplit(".", 1)[-1]
            try:
                port = int(port_str)
                addr = local_addr.rsplit(".", 1)[0]
                ports.append({"port": port, "address": addr, "process": "", "raw": line.strip()})
            except ValueError:
                pass
    return ports


def _listening_sockets() -> list[dict]:
    """Listening TCP and bound UDP sockets, straight from psutil.

    Windows has no ss and its netstat prints something different again, so this
    goes to the same API psutil already uses for the interface inventory. It
    reports every socket without needing administrator.
    """
    try:
        connections = psutil.net_connections(kind="inet")
    except (psutil.Error, OSError):
        return []

    ports = []
    for conn in connections:
        if not conn.laddr:
            continue
        if conn.type == socket.SOCK_STREAM and conn.status != psutil.CONN_LISTEN:
            continue

        process = ""
        if conn.pid:
            try:
                process = psutil.Process(conn.pid).name()
            except (psutil.Error, OSError):
                process = ""

        protocol = "tcp" if conn.type == socket.SOCK_STREAM else "udp"
        ports.append({
            "port": conn.laddr.port,
            "address": conn.laddr.ip,
            "process": process,
            "raw": f"{protocol} {conn.laddr.ip}:{conn.laddr.port} {process}".strip(),
        })
    return ports


def _check_listening_ports(findings: list[Finding]) -> None:
    if IS_LINUX:
        output = _run(["ss", "-tlnup"])
        ports = _parse_ss_output(output)
    elif IS_MACOS:
        output = _run(["netstat", "-an", "-p", "tcp"])
        ports = _parse_netstat_output(output)
    elif IS_WINDOWS:
        ports = _listening_sockets()
    else:
        return

    if not ports:
        findings.append(Finding(
            id="NET-001",
            title="Unable to enumerate listening ports",
            description="Could not retrieve the list of listening ports.",
            severity=Severity.INFO,
            recommendation="Check permissions for ss/netstat.",
            steps=[
                'No socket list came back, so treat this as unknown rather than as nothing listening.',
                'Run the command by hand and see what it says.',
            ],
            commands=by_platform(
                linux=[
                    'sudo ss -tlnup',
                ],
                macos=[
                    'sudo netstat -an -p tcp',
                    'sudo lsof -i -P | grep LISTEN',
                ],
                windows=[
                    'Get-NetTCPConnection -State Listen | Select-Object LocalAddress, LocalPort, OwningProcess',
                ],
            ),
            details={},
            module="network",
        ))
        return

    expected_ports = config.active().expected_ports
    wildcard_ports = []
    management_ports = []
    remote_desktop = []
    suspicious = []

    for p in ports:
        addr = p["address"]
        port = p["port"]

        if addr in WILDCARD_ADDRESSES:
            if IS_WINDOWS and port == RDP_PORT:
                remote_desktop.append(p)
            elif IS_WINDOWS and port in WINDOWS_MANAGEMENT_PORTS:
                management_ports.append(p)
            elif IS_WINDOWS and port >= WINDOWS_DYNAMIC_PORT_FLOOR:
                pass
            elif port not in expected_ports:
                wildcard_ports.append(p)

        if port in SUSPICIOUS_PORTS:
            suspicious.append({**p, "reason": SUSPICIOUS_PORTS[port]})

    if wildcard_ports:
        example_port = wildcard_ports[0]["port"]
        findings.append(Finding(
            id="NET-002",
            title="Ports exposed on all interfaces",
            description=f"{len(wildcard_ports)} port(s) are listening on 0.0.0.0/:: (publicly accessible).",
            severity=Severity.HIGH,
            recommendation="Bind services to 127.0.0.1 or specific interfaces unless public access is required.",
            steps=[
                'For each port below, find out which process holds it.',
                'If the service has no business being reachable from another machine, bind it to 127.0.0.1 in its own configuration. That is a better fix than a firewall rule, because it cannot be undone by someone editing the firewall.',
                'If it does need to be reachable, restrict who can reach it rather than leaving it open to everything.',
            ],
            commands=by_platform(
                linux=[
                    f"sudo ss -tlnp '( sport = :{example_port} )'",
                    f"sudo ufw allow from 192.168.1.0/24 to any port {example_port} proto tcp",
                    f"sudo ufw deny {example_port}",
                ],
                macos=[
                    f"sudo lsof -i :{example_port} -P",
                ],
                windows=[
                    f"Get-NetTCPConnection -State Listen -LocalPort {example_port} | Select-Object OwningProcess",
                    "Get-Process -Id <pid> | Select-Object Name, Path",
                    f"New-NetFirewallRule -DisplayName 'Restrict {example_port}' -Direction Inbound -LocalPort {example_port} -Protocol TCP -RemoteAddress 192.168.1.0/24 -Action Allow",
                ],
            ),
            details={"exposed_ports": [{"port": p["port"], "raw": p["raw"]} for p in wildcard_ports]},
            module="network",
        ))

    if suspicious:
        flagged_port = suspicious[0]["port"]
        findings.append(Finding(
            id="NET-003",
            title="Suspicious ports detected",
            description=f"{len(suspicious)} port(s) match known suspicious port numbers.",
            severity=Severity.CRITICAL,
            recommendation="Investigate immediately. These ports are commonly associated with malicious activity.",
            steps=[
                'Before you kill anything, write down the process id, the binary path and the parent process. Killing it first destroys the only evidence of what it was.',
                'Look at where the binary lives and when it was written. A listener out of a temp directory or a user profile is not a misconfiguration.',
                'If you do not recognise it, take the machine off the network and treat it as compromised rather than as a port to close.',
            ],
            commands=by_platform(
                linux=[
                    f"sudo ss -tlnp | grep :{flagged_port}",
                    f"sudo lsof -i :{flagged_port} -P",
                    "ps -fp <pid>; ls -l /proc/<pid>/exe; ls -l /proc/<pid>/cwd",
                ],
                macos=[
                    f"sudo lsof -i :{flagged_port} -P",
                    "ps -fp <pid>",
                ],
                windows=[
                    f"Get-NetTCPConnection -LocalPort {flagged_port} | Select-Object OwningProcess, State",
                    'Get-Process -Id <pid> | Select-Object Name, Path, StartTime',
                    'Get-CimInstance Win32_Process -Filter "ProcessId=<pid>" | Select-Object CommandLine, ParentProcessId',
                ],
            ),
            details={"suspicious_ports": suspicious},
            module="network",
        ))

    if remote_desktop:
        findings.append(Finding(
            id="NET-009",
            title="Remote Desktop is listening on all interfaces",
            description="RDP (port 3389) accepts connections on every interface, which is the front door most ransomware knocks on.",
            severity=Severity.HIGH,
            recommendation="Reach RDP through a VPN, or restrict port 3389 to known addresses in Windows Firewall.",
            steps=[
                'Decide whether RDP needs to be reachable at all. If nobody connects to this machine remotely, turn it off entirely.',
                'If it is needed, put it behind a VPN, or restrict the firewall rule to the addresses it should come from. RDP open to the internet is how most ransomware gets in, and changing the port does not help.',
                'Make sure NLA is required and that every account allowed to use it has a real password.',
            ],
            commands=by_platform(
                windows=[
                    "Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server' -Name fDenyTSConnections -Value 1   # turn RDP off",
                    "Set-NetFirewallRule -DisplayGroup 'Remote Desktop' -RemoteAddress 192.168.1.0/24",
                    "Get-LocalGroupMember -SID 'S-1-5-32-555'   # who is allowed to use RDP",
                ],
            ),
            details={"ports": [p["raw"] for p in remote_desktop]},
            references=["ATT&CK T1021.001 Remote Desktop Protocol"],
            module="network",
        ))

    if management_ports:
        findings.append(Finding(
            id="NET-010",
            title="Windows file sharing and RPC reachable on all interfaces",
            description=f"{len(management_ports)} Windows management port(s) are listening on every interface.",
            severity=Severity.MEDIUM,
            recommendation="These are on by default. What matters is that the firewall blocks them on public networks.",
            steps=[
                'This is how Windows ships, so the question is not whether they listen but who can reach them.',
                'Check that the public profile blocks inbound by default, and that file sharing is not allowed through it.',
                'If this machine shares nothing, turn file and printer sharing off rather than firewalling around it.',
            ],
            commands=by_platform(
                windows=[
                    'Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction',
                    'Set-NetFirewallProfile -Profile Public -DefaultInboundAction Block',
                    "Get-NetFirewallRule -DisplayGroup 'File and Printer Sharing' | Select-Object DisplayName, Enabled, Profile",
                ],
            ),
            details={"ports": [
                {"port": p["port"], "service": WINDOWS_MANAGEMENT_PORTS.get(p["port"], "")}
                for p in management_ports
            ]},
            module="network",
        ))

    findings.append(Finding(
        id="NET-004",
        title="Listening ports inventory",
        description=f"{len(ports)} port(s) currently listening.",
        severity=Severity.INFO,
        recommendation="Review listening ports regularly.",
        commands=by_platform(
            linux=[
                'sudo ss -tlnup',
            ],
            macos=[
                'sudo lsof -i -P | grep LISTEN',
            ],
            windows=[
                'Get-NetTCPConnection -State Listen | Sort-Object LocalPort | Select-Object LocalAddress, LocalPort, OwningProcess',
            ],
        ),
        details={"count": len(ports), "ports": [p["port"] for p in ports]},
        module="network",
    ))


def _windows_firewall_profiles() -> dict[str, bool | None]:
    """Each firewall profile and whether it is on. None when it can't be read."""
    profiles: dict[str, bool | None] = {}

    for row in powershell_json("Get-NetFirewallProfile | Select-Object Name,Enabled"):
        name = str(row.get("Name", "")).strip()
        if name:
            profiles[name] = to_bool(row.get("Enabled"))

    if profiles:
        return profiles

    # Get-NetFirewallProfile needs the firewall module, which older builds and
    # trimmed server installs don't always have. The registry is always there.
    for name, key in FIREWALL_PROFILE_KEYS.items():
        enabled = to_int(registry_value("HKLM", key, "EnableFirewall"))
        profiles[name] = None if enabled is None else bool(enabled)

    return profiles


def _check_windows_firewall(findings: list[Finding]) -> None:
    profiles = _windows_firewall_profiles()
    known = {name: state for name, state in profiles.items() if state is not None}

    if not known:
        findings.append(Finding(
            id="NET-005",
            title="Firewall state unavailable",
            description="Could not determine whether Windows Firewall is enabled.",
            severity=Severity.INFO,
            recommendation=elevation_hint(),
            steps=[
                'The firewall did not answer, which is not the same as being off. Do not read this as either.',
                'Check it by hand, elevated.',
            ],
            commands=by_platform(
                windows=[
                    'Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction',
                    'netsh advfirewall show allprofiles state',
                ],
            ),
            details={},
            module="network",
        ))
        return

    disabled = sorted(name for name, state in known.items() if not state)

    if not disabled:
        findings.append(Finding(
            id="NET-005",
            title="Windows Firewall is enabled",
            description=f"All {len(known)} firewall profile(s) are turned on.",
            severity=Severity.INFO,
            recommendation="Keep the firewall enabled and review inbound rules regularly.",
            details={"profiles": known},
            module="network",
        ))
        return

    everything_off = len(disabled) == len(known)
    findings.append(Finding(
        id="NET-006",
        title="Windows Firewall is off" if everything_off else "Windows Firewall is off for some profiles",
        description=f"The firewall is disabled for: {', '.join(disabled)}.",
        severity=Severity.CRITICAL if everything_off else Severity.HIGH,
        recommendation="Turn the firewall on for every profile, and have it block inbound by default.",
        steps=[
            'Turn the firewall on for all three profiles. Public is the one that matters on a network you do not control.',
            'Check the default inbound action is Block, since an enabled firewall that allows everything inbound is decoration.',
            'If a group policy is turning it off, fix it there instead, or it will be off again after the next refresh.',
        ],
        commands=by_platform(
            windows=[
                'Set-NetFirewallProfile -All -Enabled True',
                'Set-NetFirewallProfile -All -DefaultInboundAction Block -DefaultOutboundAction Allow',
                'Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction',
            ],
        ),
        details={"profiles": known, "disabled": disabled},
        module="network",
    ))


def _check_firewall(findings: list[Finding]) -> None:
    if IS_WINDOWS:
        _check_windows_firewall(findings)
        return

    if IS_LINUX:
        ufw = _run(["ufw", "status"])
        if ufw and "active" in ufw.lower():
            findings.append(Finding(
                id="NET-005",
                title="Firewall (UFW) is active",
                description="UFW firewall is enabled and active.",
                severity=Severity.INFO,
                recommendation="Keep the firewall enabled and review rules regularly.",
                details={"status": ufw},
                module="network",
            ))
            return

        iptables = _run(["iptables", "-L", "-n", "--line-numbers"])
        if iptables and len(iptables.splitlines()) > 3:
            findings.append(Finding(
                id="NET-005",
                title="Firewall (iptables) has rules configured",
                description="iptables rules are in place.",
                severity=Severity.INFO,
                recommendation="Review iptables rules periodically.",
                details={"rules_preview": iptables[:2000]},
                module="network",
            ))
            return

        nft = _run(["nft", "list", "ruleset"])
        if nft and nft.strip():
            findings.append(Finding(
                id="NET-005",
                title="Firewall (nftables) has rules configured",
                description="nftables rules are in place.",
                severity=Severity.INFO,
                recommendation="Review nftables rules periodically.",
                details={"rules_preview": nft[:2000]},
                module="network",
            ))
            return

        findings.append(Finding(
            id="NET-006",
            title="No firewall detected",
            description="No active firewall (UFW, iptables, nftables) was detected.",
            severity=Severity.CRITICAL,
            recommendation="Put a default-deny inbound policy in place, allowing back only what this machine serves.",
            steps=[
                'If you are connected over SSH, allow the SSH port BEFORE enabling the firewall. Enabling a default-deny policy from a remote session with no rule for it ends the session and does not give it back.',
                'Set the default policy to deny inbound and allow outbound, then add back only what this machine actually serves.',
                'Check the rules survive a reboot. ufw and firewalld persist on their own; plain iptables rules do not.',
            ],
            commands=by_platform(
                linux=[
                    'sudo ufw allow 22/tcp        # first, if you are on SSH',
                    'sudo ufw default deny incoming',
                    'sudo ufw default allow outgoing',
                    'sudo ufw enable',
                    'sudo ufw status verbose',
                ],
            ),
            details={},
            module="network",
        ))

    elif IS_MACOS:
        pf_status = _run(["pfctl", "-s", "info"])
        if pf_status and "enabled" in pf_status.lower():
            findings.append(Finding(
                id="NET-005",
                title="Firewall (PF) is enabled",
                description="macOS Packet Filter firewall is active.",
                severity=Severity.INFO,
                recommendation="Keep the firewall enabled.",
                details={"status": pf_status[:1000]},
                module="network",
            ))
        else:
            findings.append(Finding(
                id="NET-006",
                title="No firewall detected",
                description="macOS firewall does not appear to be enabled.",
                severity=Severity.HIGH,
                recommendation="Enable the macOS firewall in System Settings > Network > Firewall.",
                steps=[
                    'Turn the application firewall on, either in System Settings or from the command line.',
                    'Turn on stealth mode as well if this machine has no reason to answer pings from the local network.',
                ],
                commands=by_platform(
                    macos=[
                        'sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on',
                        'sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setstealthmode on',
                        '/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate',
                    ],
                ),
                details={},
                module="network",
            ))


def _check_active_connections(findings: list[Finding]) -> None:
    if IS_WINDOWS:
        established = _established_connections()
    elif IS_LINUX:
        established = _established_from_text(_run(["ss", "-tunp"]))
    elif IS_MACOS:
        established = _established_from_text(_run(["netstat", "-an", "-p", "tcp"]))
    else:
        return

    if len(established) > config.active().connection_threshold:
        findings.append(Finding(
            id="NET-007",
            title="High number of established connections",
            description=f"{len(established)} active connections detected.",
            severity=Severity.MEDIUM,
            recommendation="Investigate if the connection count is unexpectedly high.",
            steps=[
                'Group the connections by remote address. A browser or a sync client explains hundreds of them; one unknown process holding a dozen connections to a single address does not.',
                'Match the busiest ones back to a process.',
            ],
            commands=by_platform(
                linux=[
                    'ss -tunp state established',
                    "ss -tun state established | awk '{print $5}' | cut -d: -f1 | sort | uniq -c | sort -rn | head",
                ],
                windows=[
                    'Get-NetTCPConnection -State Established | Group-Object RemoteAddress | Sort-Object Count -Descending | Select-Object -First 10 Count, Name',
                    'Get-NetTCPConnection -State Established | Select-Object RemoteAddress, RemotePort, OwningProcess',
                ],
            ),
            details={"count": len(established)},
            module="network",
        ))


def _established_from_text(output: str) -> list[str]:
    if not output:
        return []
    return [line.strip() for line in output.splitlines() if "ESTAB" in line or "ESTABLISHED" in line]


def _established_connections() -> list[str]:
    try:
        connections = psutil.net_connections(kind="tcp")
    except (psutil.Error, OSError):
        return []

    return [
        f"{c.laddr.ip}:{c.laddr.port} -> {c.raddr.ip}:{c.raddr.port}"
        for c in connections
        if c.status == psutil.CONN_ESTABLISHED and c.laddr and c.raddr
    ]


def _check_interfaces(findings: list[Finding]) -> None:
    addrs = psutil.net_if_addrs()
    interface_count = len(addrs)

    if interface_count > 0:
        iface_names = list(addrs.keys())
        findings.append(Finding(
            id="NET-008",
            title="Network interfaces inventory",
            description=f"{interface_count} network interface(s) detected.",
            severity=Severity.INFO,
            recommendation="Review network interfaces for unauthorized adapters.",
            commands=by_platform(
                linux=[
                    'ip -brief address',
                ],
                macos=[
                    'ifconfig -a',
                ],
                windows=[
                    'Get-NetAdapter | Select-Object Name, InterfaceDescription, Status',
                ],
            ),
            details={"interfaces": iface_names},
            module="network",
        ))
