"""Helpers every test file gets.

Two of the audit modules are packages rather than single files, because the
checks in them outgrew one. That is invisible from outside — the findings, the
module names and `-m system` are all unchanged — but it is not invisible to
monkeypatch: setting an attribute on the package does not reach the submodule
that looks the name up. `patch` below sets it everywhere in the package, so a
test says what it means rather than where the code happens to live today.
"""

from __future__ import annotations

import importlib
import os
import pkgutil

import pytest


def targets(module) -> list:
    """A module, or a package and every module inside it."""
    path = getattr(module, "__path__", None)
    if path is None:
        return [module]

    inside = []
    for _, name, _ in pkgutil.iter_modules(path):
        try:
            inside.append(importlib.import_module(f"{module.__name__}.{name}"))
        except Exception:
            # A package may hold modules that only import on another platform.
            # Skipping them is right: the name being patched is not in one.
            continue
    return [module, *inside]


def patch(monkeypatch, module, name: str, value) -> None:
    """Set one name wherever the code that reads it will look.

    Inside a package that means every submodule defining it, and not the
    package itself: a package can answer for a name it does not hold, and
    setting it there would shadow rather than replace.
    """
    inside = [target for target in targets(module)[1:] if name in vars(target)]
    if inside:
        for target in inside:
            monkeypatch.setattr(target, name, value)
        return

    # raising=True, so a typo in a test still fails loudly.
    monkeypatch.setattr(module, name, value)


# A handful of tests describe a POSIX machine and use a real one to do it: mode
# bits that mean something, a directory that can be made unreadable, a home
# directory whose path has no colon in it. Windows has none of those — chmod
# there sets one read-only flag and drops the rest, so a file written 0600 reads
# back 0666, and a 0000 directory still lists. Pinning a module to
# `IS_WINDOWS = False` says which branch runs; it does not put a POSIX
# filesystem underneath it. The Windows half of each of these checks has a test
# of its own in test_windows.py, which is where that platform is covered.
needs_a_posix_host = pytest.mark.skipif(
    os.name == "nt", reason="needs a filesystem with POSIX permissions and POSIX paths",
)


@pytest.fixture
def as_windows(monkeypatch):
    """Point a module, or a whole package, at Windows without needing one."""
    def apply(*modules):
        for module in modules:
            for flag, value in (("IS_WINDOWS", True), ("IS_LINUX", False), ("IS_MACOS", False)):
                for target in targets(module):
                    if hasattr(target, flag):
                        monkeypatch.setattr(target, flag, value)
    return apply
