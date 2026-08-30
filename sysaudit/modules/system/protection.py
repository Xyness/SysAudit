"""Whether the things meant to be watching and encrypting are doing it."""


import os


from ...host import (
    IS_WINDOWS,
    by_platform,
    elevation_hint,
    powershell_json,
    to_bool,
    to_int,
)
from ...models import Finding, Severity

# Windows reports drive encryption as 0 off / 1 on / 2 unknown.
BITLOCKER_PROTECTION_ON = 1


def _check_antivirus(findings: list[Finding]) -> None:
    if not IS_WINDOWS:
        return

    status = powershell_json(
        "Get-MpComputerStatus | Select-Object AMServiceEnabled,RealTimeProtectionEnabled,"
        "AntivirusSignatureAge,AntispywareSignatureAge",
        timeout=60,
    )
    registered = powershell_json(
        "Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | "
        "Select-Object displayName",
        timeout=60,
    )
    other_products = [
        str(p.get("displayName", ""))
        for p in registered
        if "defender" not in str(p.get("displayName", "")).lower()
    ]

    if not status:
        findings.append(Finding(
            id="SYS-013",
            title="Antivirus status unavailable",
            description=(
                f"Defender status could not be read. Registered products: {', '.join(other_products)}."
                if other_products
                else "Defender status could not be read and no other antivirus is registered."
            ),
            severity=Severity.INFO,
            recommendation=elevation_hint(),
            steps=[
                'Defender reports its status to administrators only, so this may just be the privilege level.',
                'Re-run elevated. If it still says nothing, check that the antivirus service is running at all.',
            ],
            commands=by_platform(
                windows=[
                    'Get-MpComputerStatus | Select-Object AMServiceEnabled, RealTimeProtectionEnabled',
                    'Get-Service WinDefend, SecurityHealthService | Select-Object Name, Status',
                ],
            ),
            details={"registered_products": other_products},
            references=["ATT&CK T1562.001 Disable or Modify Tools"],
            module="system",
        ))
        return

    realtime = to_bool(status[0].get("RealTimeProtectionEnabled"))
    if realtime is False:
        findings.append(Finding(
            id="SYS-013",
            title="Real-time protection is off",
            description=(
                f"Microsoft Defender real-time protection is disabled. Another product is registered: {', '.join(other_products)}."
                if other_products
                else "Microsoft Defender real-time protection is disabled and no other antivirus is registered."
            ),
            # A third-party antivirus legitimately switches Defender off, so that
            # case is worth reporting but isn't the same problem as no antivirus.
            severity=Severity.MEDIUM if other_products else Severity.HIGH,
            recommendation="Turn real-time protection back on, or confirm the third-party product is actually running.",
            steps=[
                'If a third-party antivirus is meant to be running, confirm it actually is. Defender steps aside for a registered product, and a product that registered and then died leaves nothing watching.',
                'Otherwise turn real-time protection back on.',
                'If it switches itself off again, stop treating it as a setting: that is what malware does first.',
            ],
            commands=by_platform(
                windows=[
                    'Set-MpPreference -DisableRealtimeMonitoring $false',
                    'Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled, AMServiceEnabled',
                    'Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | Select-Object displayName',
                ],
            ),
            details={"registered_products": other_products},
            references=["ATT&CK T1562.001 Disable or Modify Tools"],
            module="system",
        ))

    signature_age = to_int(status[0].get("AntivirusSignatureAge"))
    if signature_age is not None and signature_age > 7:
        findings.append(Finding(
            id="SYS-014",
            title="Antivirus signatures are stale",
            description=f"Defender definitions are {signature_age} days old.",
            severity=Severity.MEDIUM,
            recommendation="Update the definitions, then find out why they fell this far behind.",
            steps=[
                'Update the definitions by hand.',
                'If they were that far behind, the update path is broken rather than slow. Check that Windows Update works at all.',
            ],
            commands=by_platform(
                windows=[
                    'Update-MpSignature',
                    'Get-MpComputerStatus | Select-Object AntivirusSignatureLastUpdated, AntivirusSignatureVersion',
                ],
            ),
            details={"signature_age_days": signature_age},
            module="system",
        ))


def _check_disk_encryption(findings: list[Finding]) -> None:
    if not IS_WINDOWS:
        return

    system_drive = os.environ.get("SystemDrive", "C:")
    volumes = powershell_json(
        "Get-CimInstance -Namespace root/cimv2/security/microsoftvolumeencryption "
        "-ClassName Win32_EncryptableVolume | Select-Object DriveLetter,ProtectionStatus",
        timeout=60,
    )

    if not volumes:
        findings.append(Finding(
            id="SYS-015",
            title="Disk encryption status unavailable",
            description="Could not determine whether the system drive is encrypted.",
            severity=Severity.INFO,
            recommendation=elevation_hint(),
            steps=[
                'BitLocker only reports to administrators, so this is probably the privilege level rather than an answer.',
                'Re-run elevated, or check the drive by hand.',
            ],
            commands=by_platform(
                windows=[
                    'manage-bde -status $env:SystemDrive',
                ],
            ),
            details={},
            module="system",
        ))
        return

    for volume in volumes:
        if str(volume.get("DriveLetter", "")).upper() != system_drive.upper():
            continue
        if to_int(volume.get("ProtectionStatus")) != BITLOCKER_PROTECTION_ON:
            findings.append(Finding(
                id="SYS-015",
                title="System drive is not encrypted",
                description=f"BitLocker protection is not active on {system_drive}.",
                severity=Severity.MEDIUM,
                recommendation="Turn on BitLocker for the system drive, and store the recovery key somewhere safe.",
                steps=[
                    'Turn BitLocker on for the system drive.',
                    'Save the recovery key somewhere that is not this machine. Without it, a firmware change can lock you out of your own disk.',
                    'Encryption runs in the background; the drive is only protected once it reports 100 percent.',
                ],
                commands=by_platform(
                    windows=[
                        'Enable-BitLocker -MountPoint $env:SystemDrive -EncryptionMethod XtsAes256 -UsedSpaceOnly -TpmProtector',
                        'Add-BitLockerKeyProtector -MountPoint $env:SystemDrive -RecoveryPasswordProtector',
                        'manage-bde -status $env:SystemDrive',
                    ],
                ),
                details={"drive": system_drive, "protection_status": volume.get("ProtectionStatus")},
                module="system",
            ))
        return
