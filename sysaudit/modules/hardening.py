"""What the operating system has been told to protect itself from.

Everything else in this tool looks for something that is wrong. This looks for
something that is missing, which is a different question and reads differently:
nothing here is a way in on its own. Each one is a wall that was never built,
and they matter on the day something else has already gone wrong.

That is also why almost all of it is severity medium and below. A machine with
every one of these turned off is not compromised; it is a machine where the
first mistake goes further than it had to.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

from ..host import (
    IS_LINUX,
    elevation_hint,
    IS_MACOS,
    IS_WINDOWS,
    by_platform,
    powershell_json,
    registry_value,
    run_command as _run,
    to_int,
)
from ..models import Finding, Severity

# What the `sysaudit modules` catalogue prints for this module.
SUMMARY = "kernel settings, mandatory access control, secure boot, trust store, logging"
PRIVILEGE = "partly"

# (sysctl name, wanted value, comparison, what turning it off gives away).
# "min" means anything at or above the value is fine, which is how the ones
# with more than two settings work.
KERNEL_SETTINGS = (
    ("kernel.yama.ptrace_scope", 1, "min",
     "lets any process read the memory of any other running as the same user, which is how a "
     "compromised program takes the keys out of a running ssh-agent"),
    ("fs.protected_symlinks", 1, "eq",
     "lets a symlink planted in a shared directory redirect a privileged program's writes"),
    ("fs.protected_hardlinks", 1, "eq",
     "lets a hardlink to a file you cannot read be made somewhere a privileged program will open it"),
    ("fs.suid_dumpable", 0, "eq",
     "writes a core dump for a setuid program, which is a file containing whatever was in its memory"),
    ("kernel.dmesg_restrict", 1, "eq",
     "lets any user read the kernel log, which routinely names addresses an exploit needs"),
    ("kernel.kptr_restrict", 1, "min",
     "prints kernel pointers to unprivileged readers, which is the address an exploit is looking for"),
    ("net.ipv4.conf.all.accept_redirects", 0, "eq",
     "accepts an ICMP redirect, which is somebody else on the network changing this machine's routing"),
    ("net.ipv4.conf.all.rp_filter", 1, "min",
     "accepts packets arriving on an interface that could not have carried them, which is spoofing"),
)

ASLR_SETTING = "kernel.randomize_va_space"

# Named rather than written inline, so the Linux half of this module can be
# pointed at a fabricated tree and run on a runner that is not Linux, which is
# how the rest of the tool tests the parts of itself it cannot execute.
PROC_SYS = Path("/proc/sys")
SELINUX_ENFORCE = Path("/sys/fs/selinux/enforce")
APPARMOR_PROFILES = Path("/sys/kernel/security/apparmor/profiles")
EFI_FIRMWARE = Path("/sys/firmware/efi")
EFI_VARS = EFI_FIRMWARE / "efivars"

# Registry rather than PowerShell wherever there is a choice: it answers on a
# trimmed server install, it answers the same in every language, and it does
# not cost a process.
WDIGEST_KEY = r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest"
LSA_KEY = r"SYSTEM\CurrentControlSet\Control\Lsa"
SECUREBOOT_KEY = r"SYSTEM\CurrentControlSet\Control\SecureBoot\State"
SMB1_KEY = r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"
SMB1_DRIVER_KEY = r"SYSTEM\CurrentControlSet\Services\mrxsmb10"
DNSCLIENT_POLICY_KEY = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient"
SCRIPTBLOCK_KEY = r"SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"

# A driver whose Start value is 4 is disabled. Anything below that loads it.
SERVICE_DISABLED = 4

# Where a certificate authority added by somebody on this machine lands, as
# opposed to the ones the distribution ships and updates.
LOCAL_CA_DIRECTORIES = (
    "/usr/local/share/ca-certificates",
    "/etc/pki/ca-trust/source/anchors",
    "/usr/share/pki/trust/anchors",
)

# Products whose whole job is to sit in the middle of a TLS connection and read
# it. Every one of them is legitimate somewhere and every one of them means the
# machine's HTTPS is being read by something, which is worth saying out loud
# rather than leaving in a certificate store nobody opens.
INTERCEPTION_NAMES = (
    "fiddler", "charles proxy", "mitmproxy", "portswigger", "burp",
    "zscaler", "netskope", "bluecoat", "blue coat", "forcepoint",
    "cisco umbrella", "opendns", "sslsplit", "proxysg", "websense",
)

# journald keeps the log in memory unless this directory exists, and a log kept
# in memory is a log that ends at the next reboot.
JOURNAL_PERSISTENT = Path("/var/log/journal")


async def run(findings: list[Finding]) -> None:
    loop = asyncio.get_event_loop()
    await asyncio.gather(
        loop.run_in_executor(None, _check_aslr, findings),
        loop.run_in_executor(None, _check_kernel_settings, findings),
        loop.run_in_executor(None, _check_mandatory_access_control, findings),
        loop.run_in_executor(None, _check_macos_protections, findings),
        loop.run_in_executor(None, _check_legacy_protocols, findings),
        loop.run_in_executor(None, _check_credential_protection, findings),
        loop.run_in_executor(None, _check_secure_boot, findings),
        loop.run_in_executor(None, _check_command_logging, findings),
        loop.run_in_executor(None, _check_trust_store, findings),
        loop.run_in_executor(None, _check_log_retention, findings),
    )


def sysctl(name: str) -> int | None:
    """One kernel setting, read out of /proc rather than out of a subprocess.

    /proc/sys is where sysctl reads from, it is a file read rather than a
    process, and it answers identically whether or not the sysctl binary is
    installed — which on a container image it often is not.
    """
    if not IS_LINUX:
        return None

    path = PROC_SYS / name.replace(".", "/")
    try:
        return to_int(path.read_text().strip().split()[0], None)
    except (OSError, IndexError, UnicodeError):
        return None


def _check_aslr(findings: list[Finding]) -> None:
    value = sysctl(ASLR_SETTING)
    if value is None or value == 2:
        return

    findings.append(Finding(
        id="HARD-001",
        title="Address space layout randomisation is not fully on",
        description=(
            f"{ASLR_SETTING} is {value} rather than 2. Programs on this machine are loaded at "
            "addresses an attacker can predict, which is the assumption most memory-corruption "
            "exploits are written against."
        ),
        severity=Severity.HIGH,
        recommendation="Set it back to 2 and find out what set it to something else.",
        steps=[
            'Every Linux distribution ships this at 2. A machine where it is not at 2 was changed by somebody, and the reason is usually a debugger, a profiler, or a benchmark from years ago.',
            'Turning it off does not make anything vulnerable on its own. What it does is turn a class of bug that usually ends in a crash into one that ends in a shell.',
            'Set it now with sysctl -w, then find the file under /etc/sysctl.d that sets it, or it comes back at the next boot.',
        ],
        commands=by_platform(
            linux=[
                'sudo sysctl -w kernel.randomize_va_space=2',
                'grep -rn randomize_va_space /etc/sysctl.conf /etc/sysctl.d/',
                'echo "kernel.randomize_va_space = 2" | sudo tee /etc/sysctl.d/99-aslr.conf',
            ],
        ),
        details={ASLR_SETTING: value},
        module="hardening",
    ))


def _check_kernel_settings(findings: list[Finding]) -> None:
    if not IS_LINUX:
        return

    off: list[dict] = []
    unreadable = 0

    for name, wanted, comparison, consequence in KERNEL_SETTINGS:
        value = sysctl(name)
        if value is None:
            unreadable += 1
            continue
        ok = value >= wanted if comparison == "min" else value == wanted
        if not ok:
            off.append({"setting": name, "value": value, "wanted": wanted, "gives_away": consequence})

    if not off:
        return

    # ptrace_scope is the one on this list that an attacker uses the same
    # afternoon rather than in combination with a second bug.
    serious = any(entry["setting"] == "kernel.yama.ptrace_scope" for entry in off)

    findings.append(Finding(
        id="HARD-002",
        title="Kernel hardening settings that are switched off",
        description=(
            f"{len(off)} kernel setting(s) are not at the value that limits what a program on this "
            "machine can reach. None of them is a way in; each is something that stops being in "
            "the way once something else has gone wrong."
        ),
        severity=Severity.MEDIUM if serious else Severity.LOW,
        recommendation="Read what each one gives away below, then set the ones that apply to this machine.",
        steps=[
            'Every entry below names the setting, what it is, and what leaving it there gives away. Read that column rather than setting all of them.',
            'Several of these are the upstream kernel default rather than something that was turned off: distributions differ on which ones they harden. That does not make the consequence different, it makes it nobody\'s decision yet.',
            'sysctl -w changes it now, and a file under /etc/sysctl.d makes it survive a reboot. Doing only the first is the common way this gets undone.',
        ],
        commands=by_platform(
            linux=[
                'sysctl kernel.yama.ptrace_scope fs.protected_symlinks fs.suid_dumpable',
                'sudo sysctl -w kernel.yama.ptrace_scope=1',
                'sudo tee /etc/sysctl.d/99-hardening.conf   # then: sudo sysctl --system',
            ],
        ),
        details={"settings": off, "unreadable": unreadable},
        module="hardening",
    ))


def _apparmor_profiles() -> int | None:
    try:
        text = APPARMOR_PROFILES.read_text(errors="replace")
    except (OSError, UnicodeError):
        return None
    return sum(1 for line in text.splitlines() if "(enforce)" in line)


def _check_mandatory_access_control(findings: list[Finding]) -> None:
    """Whether anything confines a service that has already been broken into."""
    if not IS_LINUX:
        return

    selinux = None
    try:
        selinux = SELINUX_ENFORCE.read_text().strip()
    except (OSError, UnicodeError):
        pass

    if selinux == "1":
        return

    enforcing = _apparmor_profiles()
    if enforcing:
        return

    # Neither framework is enforcing. Which of the two is absent decides what
    # the fix even looks like, so the finding says which was found.
    present = []
    if selinux is not None:
        present.append("SELinux is loaded but permissive")
    if enforcing == 0:
        present.append("AppArmor is loaded with no profile enforcing")
    if not present:
        present.append("neither SELinux nor AppArmor is loaded")

    findings.append(Finding(
        id="HARD-003",
        title="Nothing confines a service that gets broken into",
        description=(
            "; ".join(present) + ". Without one of them, a compromised service can reach "
            "everything the account it runs as can reach, which on most machines is far more "
            "than the service itself ever needed."
        ),
        severity=Severity.MEDIUM,
        recommendation="Turn on whichever one your distribution ships and leave it enforcing.",
        steps=[
            'Unix permissions answer "who is this process running as". A mandatory access control framework answers "and what is that particular program allowed to do", which is the question that matters once a program is doing something it was not written to do.',
            'Debian and Ubuntu ship AppArmor, and RHEL, Fedora and their derivatives ship SELinux. Use the one your distribution ships; the other is a project rather than a setting.',
            'Permissive mode logs what enforcing mode would have blocked. It is the right way to get there and the wrong place to stop: a machine left permissive is one where somebody meant to come back.',
        ],
        commands=by_platform(
            linux=[
                'aa-status                          # Debian and Ubuntu',
                'sestatus && getenforce             # RHEL and Fedora',
                'sudo setenforce 1                  # until reboot; then edit /etc/selinux/config',
            ],
        ),
        details={"selinux_enforce": selinux, "apparmor_enforcing_profiles": enforcing},
        module="hardening",
    ))


def _check_macos_protections(findings: list[Finding]) -> None:
    if not IS_MACOS:
        return

    off = []

    sip = _run(["csrutil", "status"]).lower()
    if sip and "disabled" in sip:
        off.append({
            "protection": "System Integrity Protection",
            "gives_away": "root can then modify the system itself: the binaries, the launch daemons and the kernel extensions",
        })

    gatekeeper = _run(["spctl", "--status"]).lower()
    if gatekeeper and "disabled" in gatekeeper:
        off.append({
            "protection": "Gatekeeper",
            "gives_away": "downloaded applications run without their signature or their notarisation being checked",
        })

    if not off:
        return

    findings.append(Finding(
        id="HARD-004",
        title="A macOS platform protection is switched off",
        description=(
            f"{len(off)} of the protections macOS enables by default {'are' if len(off) > 1 else 'is'} "
            "off. Turning either of them off takes a deliberate step, so somebody did this."
        ),
        severity=Severity.HIGH,
        recommendation="Turn it back on. Neither can be disabled by accident, so find out why it was.",
        steps=[
            'Neither of these can be turned off by an application or by a mistake. SIP takes a reboot into recovery, and Gatekeeper takes an administrator running a command on purpose.',
            'So the question is not how to turn it back on, it is who turned it off and whether whatever needed it turned off is still on the machine.',
            'SIP goes back on from recovery mode: reboot holding Command-R, open Terminal, run csrutil enable.',
        ],
        commands=[
            'csrutil status',
            'spctl --status',
            'sudo spctl --master-enable',
        ],
        details={"protections": off},
        module="hardening",
    ))


def _smb1_enabled() -> bool | None:
    """Whether SMBv1 can still be spoken. None when neither answer is readable."""
    server = to_int(registry_value("HKLM", SMB1_KEY, "SMB1"), None)
    if server == 0:
        return False

    start = to_int(registry_value("HKLM", SMB1_DRIVER_KEY, "Start"), None)
    if start is None:
        # No driver key at all is a Windows with the feature removed.
        return False if server is None else bool(server)
    return start < SERVICE_DISABLED


def _check_legacy_protocols(findings: list[Finding]) -> None:
    if not IS_WINDOWS:
        return

    legacy = []

    if _smb1_enabled():
        legacy.append({
            "protocol": "SMBv1",
            "gives_away": "a file-sharing protocol with no integrity checking, which is what WannaCry and NotPetya spread over",
        })

    # No policy value means multicast name resolution is on, which is the
    # default and is the point: absence is the risky state here.
    if to_int(registry_value("HKLM", DNSCLIENT_POLICY_KEY, "EnableMulticast"), 1) != 0:
        legacy.append({
            "protocol": "LLMNR",
            "gives_away": "answers to any name this machine fails to resolve, so anyone on the network can answer for it and collect the authentication attempt that follows",
        })

    if not legacy:
        return

    findings.append(Finding(
        id="HARD-005",
        title="Legacy network protocols are still enabled",
        description=(
            f"{len(legacy)} protocol(s) that modern Windows does not need are still available. "
            "Both are enabled by inheritance rather than by decision: they are what a machine "
            "does when nobody has said otherwise."
        ),
        severity=Severity.MEDIUM,
        recommendation="Turn off the ones nothing on this network still needs.",
        steps=[
            'Neither of these is here because somebody wanted it. They are the defaults, kept for equipment that mostly no longer exists.',
            'SMBv1: check first whether anything still speaks it. A printer or a NAS from before 2015 might, and turning it off will break that before it breaks anything else.',
            'LLMNR is the one worth doing first. It costs nothing, nothing modern uses it, and it is the first step of the most common attack on a Windows network: answer for a name that does not resolve, collect the hash that is offered, crack it or relay it.',
        ],
        commands=[
            'Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol',
            'Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol',
            'New-ItemProperty -Path "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows NT\\DNSClient" '
            '-Name EnableMulticast -Value 0 -PropertyType DWord -Force',
        ],
        details={"protocols": legacy},
        references=["ATT&CK T1557.001 LLMNR/NBT-NS Poisoning and SMB Relay"],
        module="hardening",
    ))


def _credential_guard_running() -> bool | None:
    rows = powershell_json(
        "Get-CimInstance -ClassName Win32_DeviceGuard "
        "-Namespace root\\Microsoft\\Windows\\DeviceGuard | "
        "Select-Object SecurityServicesRunning",
        timeout=45,
    )
    if not rows:
        return None
    running = rows[0].get("SecurityServicesRunning")
    if isinstance(running, list):
        return 1 in [to_int(item, -1) for item in running]
    return None


def _check_credential_protection(findings: list[Finding]) -> None:
    """What stands between a process running as SYSTEM and everybody's passwords."""
    if not IS_WINDOWS:
        return

    weaknesses = []

    if to_int(registry_value("HKLM", WDIGEST_KEY, "UseLogonCredential"), 0) == 1:
        weaknesses.append({
            "setting": "WDigest UseLogonCredential",
            "severity": "high",
            "gives_away": "keeps every logged-in user's password in memory in a form that can be read back as text, rather than only as a hash",
        })

    if to_int(registry_value("HKLM", LSA_KEY, "RunAsPPL"), 0) not in (1, 2):
        weaknesses.append({
            "setting": "LSA protection (RunAsPPL)",
            "severity": "medium",
            "gives_away": "lets any process running as SYSTEM read the memory of the process holding the credentials, which is one command in every toolkit",
        })

    if _credential_guard_running() is False:
        weaknesses.append({
            "setting": "Credential Guard",
            "severity": "medium",
            "gives_away": "leaves the credentials in ordinary kernel memory rather than behind the hypervisor, so reading them needs no exploit",
        })

    if not weaknesses:
        return

    worst = Severity.HIGH if any(w["severity"] == "high" for w in weaknesses) else Severity.MEDIUM

    findings.append(Finding(
        id="HARD-006",
        title="Windows is not protecting stored credentials",
        description=(
            f"{len(weaknesses)} protection(s) around the credentials in memory are missing. On a "
            "machine that is part of a domain, these are what decides whether one compromised "
            "workstation becomes the whole network."
        ),
        severity=worst,
        recommendation="Start with WDigest if it is listed. It is one registry value and it has no downside.",
        steps=[
            'WDigest first if it is in the list below. It is a protocol from 2003 that stores passwords in memory in a recoverable form, it is off by default on anything modern, and a value that switches it back on was put there deliberately or by something that wanted it.',
            'LSA protection stops a process running as SYSTEM from reading the credential store. Turn it on in audit mode first: a badly written smartcard or antivirus driver will be blocked by it, and audit mode tells you which before it breaks a login.',
            'Credential Guard needs virtualisation-based security, which needs Secure Boot, which is the other finding this module produces. They go together and they are worth doing together.',
        ],
        commands=[
            'Get-ItemProperty "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest" | Select-Object UseLogonCredential',
            'Set-ItemProperty "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest" -Name UseLogonCredential -Value 0',
            'New-ItemProperty -Path "HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa" -Name RunAsPPL -Value 1 -PropertyType DWord -Force',
        ],
        details={"weaknesses": weaknesses},
        references=["ATT&CK T1003.001 LSASS Memory"],
        module="hardening",
    ))


def _secure_boot_state() -> bool | None:
    """Whether the firmware verified what it booted. None when it cannot be read."""
    if IS_WINDOWS:
        return to_bool_or_none(registry_value("HKLM", SECUREBOOT_KEY, "UEFISecureBootEnabled"))

    if IS_LINUX:
        if not EFI_FIRMWARE.is_dir():
            # Booted through legacy BIOS, where there is no such thing to check.
            return None
        for path in EFI_VARS.glob("SecureBoot-*"):
            try:
                data = path.read_bytes()
            except (OSError, PermissionError):
                continue
            # Four bytes of EFI variable attributes, then the value itself.
            if len(data) >= 5:
                return data[4] == 1
        state = _run(["mokutil", "--sb-state"]).lower()
        if "enabled" in state:
            return True
        if "disabled" in state:
            return False

    return None


def to_bool_or_none(value) -> bool | None:
    number = to_int(value, None)
    return None if number is None else bool(number)


def _check_secure_boot(findings: list[Finding]) -> None:
    if IS_MACOS:
        # Apple silicon and the T2 do this and do not expose it as a setting.
        return

    state = _secure_boot_state()
    if state:
        return

    if state is None:
        if IS_WINDOWS or EFI_FIRMWARE.is_dir():
            # UEFI is there and the answer is not. On Linux the variable needs
            # root; on Windows the key does. Unknown is not off, and it is not
            # on either, so it says so rather than staying quiet.
            findings.append(Finding(
                id="HARD-009",
                title="Secure Boot state could not be read",
                description=(
                    "This machine booted through UEFI, where Secure Boot is a question worth "
                    "asking, and the answer was not readable. Treat it as unknown rather than "
                    "as on."
                ),
                severity=Severity.INFO,
                recommendation="Check it by hand. It takes one command and it needs privileges.",
                steps=[
                    'The EFI variable that holds this is readable only by root, and the registry value behind it on Windows only by an administrator.',
                    'It matters beyond itself: Credential Guard and virtualisation-based security will not run without it.',
                    elevation_hint(),
                ],
                commands=by_platform(
                    linux=['mokutil --sb-state', 'sudo od -An -t u1 /sys/firmware/efi/efivars/SecureBoot-*'],
                    windows=['Confirm-SecureBootUEFI'],
                ),
                details={},
                module="hardening",
            ))
        return

    findings.append(Finding(
        id="HARD-007",
        title="Secure Boot is off",
        description=(
            "The firmware is not checking a signature on what it boots, so a bootloader or a "
            "kernel replaced on disk starts exactly like the real one. It is also what several "
            "of the other protections on this machine are built on top of."
        ),
        severity=Severity.MEDIUM,
        recommendation="Turn it on in firmware, once you know the machine will still boot.",
        steps=[
            'This is the check that everything above the firmware rests on. Without it, the layer that decides what is trusted is itself unverified.',
            'It is a firmware setting rather than an operating system one, so it is turned on from the setup screen at boot and not from a command.',
            'Check first that the machine will boot with it on. A Linux with an out-of-tree module — an Nvidia driver, VirtualBox — needs those modules signed and enrolled, and turning Secure Boot on before doing that leaves you at a firmware screen rather than at a login prompt.',
            'On Windows, Credential Guard and virtualisation-based security both need this before they will run at all.',
        ],
        commands=by_platform(
            linux=[
                'mokutil --sb-state',
                'sudo dmesg | grep -i secure',
            ],
            windows=[
                'Confirm-SecureBootUEFI',
                'msinfo32     # "Secure Boot State" in the system summary',
            ],
        ),
        details={"secure_boot": state},
        module="hardening",
    ))


def _check_command_logging(findings: list[Finding]) -> None:
    """Whether there would be anything to read afterwards."""
    if not IS_WINDOWS:
        return

    if to_int(registry_value("HKLM", SCRIPTBLOCK_KEY, "EnableScriptBlockLogging"), 0) == 1:
        return

    findings.append(Finding(
        id="HARD-008",
        title="PowerShell is not recording what it runs",
        description=(
            "Script block logging is off, so PowerShell writes down that it ran and not what it "
            "ran. Almost everything that attacks Windows is delivered as PowerShell, usually "
            "encoded, and this is the setting that decides whether it can be read back."
        ),
        severity=Severity.LOW,
        recommendation="Turn it on. It costs a registry value and it is the difference between an investigation and a guess.",
        steps=[
            'This does not stop anything. It means that after something happens there is a record of what was run rather than a record that something was.',
            'It logs the script after PowerShell has decoded and deobfuscated it, which is the entire point: what gets written down is what actually ran, not the base64 it arrived as.',
            'Event log 4104, in Microsoft-Windows-PowerShell/Operational. Give that log a size worth having before you turn this on, or it will hold about a day.',
        ],
        commands=[
            'New-Item -Path "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging" -Force',
            'New-ItemProperty -Path "HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging" '
            '-Name EnableScriptBlockLogging -Value 1 -PropertyType DWord -Force',
            'Get-WinEvent -LogName Microsoft-Windows-PowerShell/Operational -MaxEvents 5',
        ],
        details={"script_block_logging": False},
        references=["ATT&CK T1562.002 Disable Windows Event Logging"],
        module="hardening",
    ))


def _local_certificate_authorities() -> list[dict]:
    """Certificate authorities somebody added to this machine.

    The ones a distribution ships are updated with it and are not the question.
    These are the ones a person or a policy put there, and each one can sign a
    certificate for any site on the internet that this machine will accept.
    """
    found: list[dict] = []

    for directory in LOCAL_CA_DIRECTORIES:
        path = Path(directory)
        try:
            entries = sorted(p for p in path.iterdir() if p.is_file())
        except (OSError, PermissionError):
            continue
        found.extend({"name": entry.name, "source": directory} for entry in entries)

    if IS_MACOS:
        # Only the admin domain: the system domain is Apple's own list.
        output = _run(["security", "dump-trust-settings", "-d"], timeout=30)
        for line in output.splitlines():
            stripped = line.strip()
            if stripped.startswith("Cert ") and ":" in stripped:
                found.append({"name": stripped.split(":", 1)[1].strip(),
                              "source": "admin trust settings"})

    return found


def _interception_authorities() -> list[dict]:
    """Roots whose name is a product that reads TLS for a living."""
    names: list[str] = []

    if IS_WINDOWS:
        rows = powershell_json(
            "Get-ChildItem Cert:\\LocalMachine\\Root | Select-Object Subject,Thumbprint",
            timeout=45,
        )
        names = [str(row.get("Subject", "")) for row in rows]
    else:
        bundle = Path("/etc/ssl/certs/ca-certificates.crt")
        try:
            text = bundle.read_text(encoding="utf-8", errors="replace")
        except (OSError, UnicodeError):
            text = ""
        names = [line.strip() for line in text.splitlines()
                 if line.strip() and not line.startswith("-") and len(line.strip()) < 120]
        names += [entry["name"] for entry in _local_certificate_authorities()]

    matched = []
    for name in names:
        lowered = name.lower()
        for marker in INTERCEPTION_NAMES:
            if marker in lowered:
                matched.append({"name": name.strip()[:160], "matched": marker})
                break
    return matched


def _check_trust_store(findings: list[Finding]) -> None:
    """Who this machine believes, beyond the list it was shipped with."""
    intercepting = _interception_authorities()
    local = _local_certificate_authorities()

    if intercepting:
        findings.append(Finding(
            id="HARD-010",
            title="A TLS interception certificate is trusted by this machine",
            description=(
                f"{len(intercepting)} trusted certificate authority(ies) are named after a "
                "product that decrypts TLS. This machine's HTTPS traffic can be read by whatever "
                "holds the matching key."
            ),
            severity=Severity.HIGH,
            recommendation="Confirm this is your organisation's, and remove it if it is not.",
            steps=[
                'This is not automatically wrong. A great many companies terminate TLS at the perimeter and install their own authority on every machine, on purpose, and it is the reason this check is high rather than critical.',
                'It is wrong when nobody can tell you which of those two it is. An authority in this store can issue a certificate for any site that this machine will accept without warning, including the ones you log into.',
                'A developer proxy left trusted after an afternoon of debugging is the common version of this, and it is a key sitting on the disk that signs anything.',
                'If it is not accounted for, remove it and then treat every credential typed into a browser on this machine as having been readable.',
            ],
            commands=by_platform(
                linux=[
                    'ls -la /usr/local/share/ca-certificates/',
                    'sudo rm /usr/local/share/ca-certificates/<name>.crt && sudo update-ca-certificates --fresh',
                ],
                macos=[
                    'security dump-trust-settings -d',
                    'sudo security delete-certificate -c "<name>" /Library/Keychains/System.keychain',
                ],
                windows=[
                    'Get-ChildItem Cert:\\LocalMachine\\Root | Select-Object Subject, NotAfter, Thumbprint',
                    'Remove-Item Cert:\\LocalMachine\\Root\\<thumbprint>',
                ],
            ),
            details={"authorities": intercepting},
            references=["ATT&CK T1553.004 Install Root Certificate"],
            module="hardening",
        ))
        return

    if local:
        findings.append(Finding(
            id="HARD-010",
            title="Certificate authorities added to this machine",
            description=(
                f"{len(local)} certificate authority(ies) were added here rather than shipped "
                "with the system. Each one can sign a certificate for any site, and this machine "
                "will accept it."
            ),
            severity=Severity.INFO,
            recommendation="Account for each one. This is a short list and it is worth reading once.",
            steps=[
                'The authorities a distribution ships are updated with it and are not what this is about. These are the ones a person or a policy put here.',
                'Every one of them can issue a certificate for any name on the internet that this machine will trust without complaint. That is what a certificate authority is, and it is why the list should be short and known.',
                'An internal CA for internal services is the ordinary reason. One nobody can account for is not.',
            ],
            commands=by_platform(
                linux=[
                    'ls -la /usr/local/share/ca-certificates/ /etc/pki/ca-trust/source/anchors/',
                    'openssl x509 -in <file> -noout -subject -issuer -dates',
                ],
                macos=['security dump-trust-settings -d'],
            ),
            details={"authorities": local[:30], "count": len(local)},
            references=["ATT&CK T1553.004 Install Root Certificate"],
            module="hardening",
        ))


def _check_log_retention(findings: list[Finding]) -> None:
    """Whether there would be anything to read after something happened."""
    if not IS_LINUX:
        return

    missing = []

    try:
        persistent = JOURNAL_PERSISTENT.is_dir()
    except OSError:
        persistent = True
    if not persistent:
        missing.append({
            "what": "a journal that survives a reboot",
            "gives_away": "journald keeps the log in memory when /var/log/journal does not exist, "
                          "so everything it holds is gone at the next boot — including the boot "
                          "that somebody rebooted the machine to end",
        })

    if not _run(["systemctl", "is-active", "auditd"], timeout=15).strip().startswith("active"):
        if _run(["systemctl", "list-unit-files", "auditd.service"], timeout=15).strip():
            missing.append({
                "what": "auditd",
                "gives_away": "the syscall audit log is where a file being read, a binary being "
                              "executed and a privilege being taken show up; without it the "
                              "record of what happened is whatever the applications chose to write",
            })

    if not missing:
        return

    findings.append(Finding(
        id="HARD-011",
        title="There would be little to read afterwards",
        description=(
            f"{len(missing)} of the things that decide whether an incident can be investigated "
            "are not in place. None of them stops anything; they decide whether the question "
            "'what happened' has an answer."
        ),
        severity=Severity.LOW,
        recommendation="Make the journal persistent first. It is one directory and one restart.",
        steps=[
            'A persistent journal is the cheap half: create /var/log/journal, restart the service, and the log stops ending at every reboot. Give it a size limit at the same time so it cannot fill the disk.',
            'auditd is the expensive half, in disk and in noise, and it is the one that answers questions the application logs cannot. Start with the rules your distribution ships rather than writing your own.',
            'Both of these are worth doing before you need them, which is the only time they can be done.',
        ],
        commands=by_platform(
            linux=[
                'sudo mkdir -p /var/log/journal && sudo systemd-tmpfiles --create --prefix /var/log/journal',
                'sudo systemctl restart systemd-journald',
                'sudo journalctl --disk-usage && sudo journalctl --vacuum-size=1G',
                'sudo systemctl enable --now auditd',
            ],
        ),
        details={"missing": missing},
        references=["ATT&CK T1562.002 Disable Windows Event Logging"],
        module="hardening",
    ))
