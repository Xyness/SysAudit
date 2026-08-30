"""Accounts, SSH keys, sudo rules, login history and password policy.

A package rather than a file, for the same reason system is: the checks
outgrew one. Findings still carry module="auth" and `-m auth` still selects it.
"""

from __future__ import annotations

import asyncio

from ...models import Finding
from . import accounts, keys, logins, policy, privileges, sshd
from .accounts import _check_local_accounts, _check_no_password, _check_uid_zero
from .keys import _check_ssh_keys
from .logins import _check_failed_logins, _check_last_logins
from .policy import _check_password_policy
from .privileges import _check_remote_desktop, _check_sudoers
from .sshd import _check_sshd_config

# What the `sysaudit modules` catalogue prints for this module.
SUMMARY = "accounts, SSH keys and the sshd config, sudo rules, logins, password policy"
PRIVILEGE = "most"

_PARTS = (accounts, keys, logins, policy, privileges, sshd)


def __getattr__(name: str):
    """Reach anything in the package by its own name, wherever it lives."""
    for part in _PARTS:
        if hasattr(part, name):
            return getattr(part, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


async def run(findings: list[Finding]) -> None:
    loop = asyncio.get_event_loop()
    await asyncio.gather(
        loop.run_in_executor(None, _check_uid_zero, findings),
        loop.run_in_executor(None, _check_no_password, findings),
        loop.run_in_executor(None, _check_local_accounts, findings),
        loop.run_in_executor(None, _check_ssh_keys, findings),
        loop.run_in_executor(None, _check_last_logins, findings),
        loop.run_in_executor(None, _check_failed_logins, findings),
        loop.run_in_executor(None, _check_sudoers, findings),
        loop.run_in_executor(None, _check_remote_desktop, findings),
        loop.run_in_executor(None, _check_password_policy, findings),
        loop.run_in_executor(None, _check_sshd_config, findings),
    )
