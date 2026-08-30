"""OS and kernel info, services, what starts on its own, escalation, patch level.

A package rather than a file, because the checks in here outgrew one. Nothing
about that is visible from outside: the findings still carry module="system",
`-m system` still selects it, and the score breakdown still has one line for
it. Only the source is in pieces.
"""

from __future__ import annotations

import asyncio

from ...models import Finding
from . import autostart, escalation, inventory, jobs, protection, updates
from .autostart import _check_autostart, _check_injected_code
from .escalation import _check_service_paths, _check_suid, _check_uac
from .inventory import _check_os_info, _check_services
from .jobs import _check_crontabs, _check_scheduled_tasks
from .protection import _check_antivirus, _check_disk_encryption
from .updates import _check_outdated_packages

# What the `sysaudit modules` catalogue prints for this module.
SUMMARY = "OS and kernel, services, what starts on its own, escalation paths, patch level"
PRIVILEGE = "partly"

_PARTS = (inventory, jobs, autostart, escalation, protection, updates)


def __getattr__(name: str):
    """Reach anything in the package by its own name.

    So that `system.is_unquoted_service_path` keeps working, and keeps working
    after the next time one of these functions moves between files. Which file
    a check lives in is not something a caller should have to know.
    """
    for part in _PARTS:
        if hasattr(part, name):
            return getattr(part, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


async def run(findings: list[Finding]) -> None:
    loop = asyncio.get_event_loop()
    await asyncio.gather(
        loop.run_in_executor(None, _check_os_info, findings),
        loop.run_in_executor(None, _check_services, findings),
        loop.run_in_executor(None, _check_crontabs, findings),
        loop.run_in_executor(None, _check_scheduled_tasks, findings),
        loop.run_in_executor(None, _check_suid, findings),
        loop.run_in_executor(None, _check_service_paths, findings),
        loop.run_in_executor(None, _check_uac, findings),
        loop.run_in_executor(None, _check_antivirus, findings),
        loop.run_in_executor(None, _check_disk_encryption, findings),
        loop.run_in_executor(None, _check_outdated_packages, findings),
        loop.run_in_executor(None, _check_autostart, findings),
        loop.run_in_executor(None, _check_injected_code, findings),
    )
