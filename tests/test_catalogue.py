"""The catalogue, which is the checks read back out of themselves.

There is no second list of what the tool can report. That is the property
worth pinning down: everything `sysaudit explain` says has to come from the
source, so that it cannot drift out of step with what the checks actually do.
"""

import ast

import pytest

from sysaudit import catalogue


def test_every_finding_in_the_tool_is_in_the_catalogue():
    checks = catalogue.checks()
    assert len(checks) > 100
    assert all(check.id for check in checks)
    assert all(check.module for check in checks)


def test_every_finding_has_a_severity():
    """Including the ones that work it out into a local name first."""
    blank = [check.id for check in catalogue.checks() if not check.severity]
    assert blank == []


def test_a_check_that_can_report_at_two_levels_says_both():
    matches = [c for c in catalogue.checks() if len(c.severities) > 1]
    assert matches, "no check with a computed severity was found"
    for check in matches:
        # Worst first, so the headline is the ceiling.
        order = [catalogue.SEVERITY_ORDER.index(s) for s in check.severities]
        assert order == sorted(order)


def test_severities_are_read_from_a_conditional():
    tree = ast.parse("Severity.CRITICAL if x else Severity.HIGH")
    assert catalogue._severities(tree.body[0].value) == ["critical", "high"]

    tree = ast.parse("Severity.LOW")
    assert catalogue._severities(tree.body[0].value) == ["low"]

    tree = ast.parse("something_else")
    assert catalogue._severities(tree.body[0].value) == []


def test_severities_are_read_from_a_local_name():
    source = (
        "def check(findings):\n"
        "    worst = Severity.HIGH if bad else Severity.MEDIUM\n"
        "    findings.append(Finding(id='X-001', severity=worst, module='m'))\n"
    )
    scope = next(catalogue._scopes(ast.parse(source)))
    found = catalogue._checks_in(scope, "x.py", catalogue._local_severities(scope))
    assert found[0].severities == ["high", "medium"]


def test_explain_returns_every_variant_of_one_id():
    """NET-005 is the firewall check and it has more than one answer."""
    variants = catalogue.explain("NET-005")
    assert len(variants) > 1
    assert {v.id for v in variants} == {"NET-005"}
    assert len({v.title for v in variants}) == len(variants)


def test_explain_is_case_insensitive_and_forgiving():
    assert catalogue.explain("net-005") == catalogue.explain(" NET-005 ")


def test_explain_finds_the_id_that_is_built_from_a_module_name():
    """Somebody reading AUTH-ERR in a report should be able to ask about it."""
    variants = catalogue.explain("AUTH-ERR")
    assert len(variants) == 1
    assert "{}" in variants[0].id


def test_an_id_that_does_not_exist():
    assert catalogue.explain("SYS-999") == []


def test_the_listed_identifiers_are_ones_you_can_look_up():
    identifiers = catalogue.identifiers()
    assert identifiers == sorted(identifiers)
    # The templated id is not something anybody types.
    assert not [i for i in identifiers if "{}" in i]
    for finding_id in identifiers:
        assert catalogue.explain(finding_id), finding_id


def test_commands_are_carried_but_never_counted_as_prose():
    """A command is the same in every language and must not reach the catalogue."""
    firewall = [c for c in catalogue.explain("NET-006") if c.severity == "critical"][0]
    assert any("ufw" in command for command in firewall.commands)
    assert not [s for s in catalogue.strings() if s.startswith("sudo ufw")]


def test_references_are_read_off_the_findings():
    with_references = [c for c in catalogue.checks() if c.references]
    assert len(with_references) > 20
    assert all(r.startswith("ATT&CK T") for c in with_references for r in c.references)


def test_the_strings_and_the_checks_come_from_one_parse():
    """Two implementations of this would eventually disagree."""
    titles = {check.title for check in catalogue.checks() if check.title}
    assert titles <= set(catalogue.strings())


def test_to_dict_is_serialisable():
    import json
    payload = json.loads(json.dumps([c.to_dict() for c in catalogue.explain("NET-006")]))
    assert payload and payload[0]["id"] == "NET-006"
