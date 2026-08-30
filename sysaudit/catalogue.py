"""Every check the tool can report, read out of the checks themselves.

There is no second list. `sysaudit explain SYS-011` does not read a table
somebody has to remember to update; it parses the module sources and reports
what the check would say if it fired. A catalogue that can drift out of step
with the code is a catalogue that eventually lies, and the only way to be sure
it cannot is for it not to exist separately.

The same parse is what the test suite compares the translation catalogue
against, so one piece of machinery answers both questions.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

MODULES_DIR = Path(__file__).parent / "modules"
ENGINE = Path(__file__).parent / "engine.py"

# The keyword arguments of Finding() that carry prose. `commands` is not here
# and must never be: a command is the same in every language.
PROSE_FIELDS = ("title", "description", "recommendation")
PROSE_LISTS = ("steps",)

# A conditional inside an f-string produces two different sentences, and both
# of them end up in front of somebody. Bounded, because the product of enough
# of them would not be.
MAX_VARIANTS = 8


# Worst first, which is the order a catalogue entry should lead with when a
# check can report at more than one level.
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")


@dataclass
class Check:
    """One place in the source where a finding is made."""

    id: str = ""
    title: str = ""
    severity: str = ""
    # More than one when the level depends on what the check found. The worst
    # of them is `severity`, because that is the ceiling, and the rest are here
    # so the catalogue does not overstate what it usually says.
    severities: list[str] = field(default_factory=list)
    module: str = ""
    description: str = ""
    steps: list[str] = field(default_factory=list)
    commands: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    source: str = ""

    def to_dict(self) -> dict:
        return {
            "id": self.id, "title": self.title, "severity": self.severity,
            "severities": self.severities,
            "module": self.module, "description": self.description,
            "steps": self.steps, "commands": self.commands,
            "references": self.references, "source": self.source,
        }


def _product(groups: list[list[str]]) -> list[str]:
    combinations = [""]
    for alternatives in groups:
        combinations = [
            prefix + alternative
            for prefix in combinations
            for alternative in alternatives
        ][:MAX_VARIANTS]
    return combinations


def alternatives(node: ast.AST) -> list[str]:
    """Every string one prose expression can produce.

    An f-string comes back as a template with {} where a value goes. A
    conditional comes back as one entry per branch, resolved, so that neither
    half of "director{'ies' if n > 1 else 'y'}" has to be reassembled by
    whoever is translating it.
    """
    if isinstance(node, ast.Constant):
        return [node.value] if isinstance(node.value, str) else []

    if isinstance(node, ast.IfExp):
        return alternatives(node.body) + alternatives(node.orelse)

    if isinstance(node, ast.JoinedStr):
        groups = []
        for value in node.values:
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                groups.append([value.value])
            elif isinstance(value, ast.FormattedValue):
                inner = alternatives(value.value) if value.format_spec is None else []
                groups.append(inner or ["{}"])
            else:
                groups.append(["{}"])
        return _product(groups)

    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = alternatives(node.left), alternatives(node.right)
        return _product([left, right]) if left and right else []

    return []


def _list_items(node: ast.AST) -> list[ast.AST]:
    """The elements of a list, whether written inline or per platform."""
    if isinstance(node, ast.List):
        return list(node.elts)
    if isinstance(node, ast.Call) and getattr(node.func, "id", "") == "by_platform":
        items: list[ast.AST] = []
        for keyword in node.keywords:
            items.extend(_list_items(keyword.value))
        return items
    return []


def _first(values: list[str]) -> str:
    return values[0] if values else ""


def _severities(node: ast.AST) -> list[str]:
    """Every level this finding can be reported at, worst first.

    More than one where the check decides between them, which several do: the
    firewall being off on every profile is not the same finding as it being off
    on one, and the source says so with a conditional.
    """
    if isinstance(node, ast.Attribute) and getattr(node.value, "id", "") == "Severity":
        return [node.attr.lower()]
    if isinstance(node, ast.IfExp):
        found = _severities(node.body) + _severities(node.orelse)
        return sorted(set(found), key=lambda s: SEVERITY_ORDER.index(s)
                      if s in SEVERITY_ORDER else len(SEVERITY_ORDER))
    return []


def _sources() -> list[Path]:
    # rglob, because a module large enough to become a package is still a
    # module, and its checks still belong in the catalogue.
    return sorted(MODULES_DIR.rglob("*.py")) + [ENGINE]


def _local_severities(scope: ast.AST) -> dict[str, list[str]]:
    """Severities a function works out into a local name before using it.

    Several checks decide the level from what they found and then pass the
    variable: `worst = HIGH if anything_serious else MEDIUM`. Reading only the
    keyword would leave those entries in the catalogue with no level at all,
    which is the one thing a catalogue entry has to have.
    """
    resolved: dict[str, list[str]] = {}
    for node in ast.walk(scope):
        if not isinstance(node, ast.Assign) or len(node.targets) != 1:
            continue
        target = node.targets[0]
        if not isinstance(target, ast.Name):
            continue
        levels = _severities(node.value)
        if levels:
            resolved.setdefault(target.id, levels)
    return resolved


def _scopes(tree: ast.AST):
    """Every function, so a Finding is read with the names around it in view."""
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            yield node


@lru_cache(maxsize=1)
def _parsed_checks() -> tuple[Check, ...]:
    """The parse, done once. The sources do not change while the process runs."""
    found: list[Check] = []

    for path in _sources():
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except (OSError, SyntaxError, UnicodeError):
            continue

        for scope in _scopes(tree):
            locals_ = _local_severities(scope)
            found.extend(_checks_in(scope, path.name, locals_))

    found.sort(key=lambda c: (c.id, c.title))
    return tuple(found)


def checks() -> list[Check]:
    """Every Finding() in the tool, as the catalogue sees it."""
    return list(_parsed_checks())


def _checks_in(scope: ast.AST, source: str, locals_: dict[str, list[str]]) -> list[Check]:
    found: list[Check] = []

    for node in ast.walk(scope):
        if not (isinstance(node, ast.Call) and getattr(node.func, "id", "") == "Finding"):
            continue

        check = Check(source=source)
        for keyword in node.keywords:
            if keyword.arg == "severity":
                check.severities = _severities(keyword.value)
                if not check.severities and isinstance(keyword.value, ast.Name):
                    check.severities = locals_.get(keyword.value.id, [])
                check.severity = check.severities[0] if check.severities else ""
            elif keyword.arg == "id":
                check.id = _first(alternatives(keyword.value))
            elif keyword.arg == "title":
                check.title = _first(alternatives(keyword.value))
            elif keyword.arg == "description":
                check.description = _first(alternatives(keyword.value))
            elif keyword.arg == "module":
                check.module = _first(alternatives(keyword.value))
            elif keyword.arg == "steps":
                check.steps = [_first(alternatives(item)) for item in _list_items(keyword.value)]
            elif keyword.arg == "commands":
                check.commands = [_first(alternatives(item)) for item in _list_items(keyword.value)]
            elif keyword.arg == "references":
                check.references = [_first(alternatives(item))
                                    for item in _list_items(keyword.value)]

        if check.id:
            found.append(check)

    return found


@lru_cache(maxsize=1)
def _parsed_strings() -> tuple[str, ...]:
    """Every translatable string, deduplicated, in the order they were found.

    Every variant of every prose field, which is more than `checks()` keeps: a
    check that can say two things has to have both of them translated.
    """
    seen: dict[str, None] = {}

    for path in _sources():
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except (OSError, SyntaxError, UnicodeError):
            continue

        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and getattr(node.func, "id", "") == "Finding"):
                continue
            for keyword in node.keywords:
                if keyword.arg in PROSE_FIELDS:
                    for text in alternatives(keyword.value):
                        if text.strip():
                            seen.setdefault(text, None)
                elif keyword.arg in PROSE_LISTS:
                    for item in _list_items(keyword.value):
                        for text in alternatives(item):
                            if text.strip():
                                seen.setdefault(text, None)

    return tuple(seen)


def strings() -> list[str]:
    """Every translatable string, deduplicated, in the order they were found.

    Every variant of every prose field, which is more than `checks()` keeps: a
    check that can say two things has to have both of them translated.
    """
    return list(_parsed_strings())


def _matches(check: Check, wanted: str) -> bool:
    """Whether this check is the one asked for.

    The module-error finding's id is built from the module name, so it appears
    in the source as a template. Somebody reading AUTH-ERR in a report should
    still be able to ask about it.
    """
    if check.id.upper() == wanted:
        return True
    if "{}" in check.id:
        prefix, _, suffix = check.id.partition("{}")
        return wanted.startswith(prefix.upper()) and wanted.endswith(suffix.upper())
    return False


def explain(finding_id: str) -> list[Check]:
    """Every variant of one finding id.

    More than one, often. NET-005 is the firewall check and it has five
    different things it can say, and they are not the same finding to read.
    """
    wanted = str(finding_id).strip().upper()
    return [check for check in checks() if _matches(check, wanted)]


def identifiers() -> list[str]:
    """The ids somebody can look up, which excludes the one built from a name."""
    return sorted({check.id for check in checks() if "{}" not in check.id})
