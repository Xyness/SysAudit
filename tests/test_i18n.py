"""Tests for speaking the language the machine is set to.

The catalogue is keyed by the English text itself, which is what keeps the
source readable and what makes it possible for a reworded finding to leave a
translation stranded. The coverage test at the bottom is the thing that stops
that being silent.
"""

import json

import pytest

from sysaudit.catalogue import strings as collect
from sysaudit import i18n
from sysaudit.locales import fr
from sysaudit.models import AuditReport, Finding, Severity
from sysaudit.report.generator import generate_html_report


@pytest.fixture(autouse=True)
def _english_afterwards():
    """The active language is process-wide, so no test may leak one into the next."""
    yield
    i18n.load("en")


# -- detection --------------------------------------------------------------


@pytest.mark.parametrize("value, expected", [
    ("fr_FR.UTF-8", "fr"),
    ("fr", "fr"),
    ("fr-CA", "fr"),
    ("en_GB.UTF-8", "en"),
    # A priority list, which is what LANGUAGE holds.
    ("fr:en:C", "fr"),
    # Not a language, the absence of a preference. Reading it as English would
    # stop the search before it reached a variable that did name one.
    ("C", None),
    ("POSIX", None),
    ("", None),
    ("pt_BR.UTF-8", None),
])
def test_normalising_a_locale(value, expected):
    assert i18n._normalise(value) == expected


def test_detection_order(monkeypatch):
    for name in i18n.LANGUAGE_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(i18n, "IS_WINDOWS", False)
    assert i18n.detect() == "en"

    monkeypatch.setenv("LANG", "fr_FR.UTF-8")
    assert i18n.detect() == "fr"

    # SYSAUDIT_LANG wins, so one run can be forced without changing the
    # environment every other command in the shell inherits.
    monkeypatch.setenv("SYSAUDIT_LANG", "en")
    assert i18n.detect() == "en"


def test_a_locale_that_names_no_language_keeps_looking(monkeypatch):
    for name in i18n.LANGUAGE_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(i18n, "IS_WINDOWS", False)
    monkeypatch.setenv("LC_ALL", "C")
    monkeypatch.setenv("LANG", "fr_FR.UTF-8")
    assert i18n.detect() == "fr"


def test_windows_is_asked_only_when_the_variables_say_nothing(monkeypatch):
    """Windows sets none of them, and somebody who set LANG there meant it."""
    for name in i18n.LANGUAGE_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(i18n, "IS_WINDOWS", True)
    monkeypatch.setattr(i18n, "_windows_language", lambda: "fr")
    assert i18n.detect() == "fr"

    monkeypatch.setenv("LANG", "en_US.UTF-8")
    assert i18n.detect() == "en"


def test_windows_langid_primary_language():
    # 0x040C is French (France): the primary language is the low ten bits.
    assert i18n.WINDOWS_PRIMARY_LANGUAGES[0x040C & 0x3FF] == "fr"
    assert i18n.WINDOWS_PRIMARY_LANGUAGES[0x0809 & 0x3FF] == "en"


# -- lookup -----------------------------------------------------------------


def test_english_is_the_identity():
    i18n.load("en")
    assert i18n.t("nothing to fix") == "nothing to fix"
    assert i18n.language() == "en"


def test_an_unknown_language_falls_back_rather_than_failing():
    i18n.load("kl")
    assert i18n.language() == "en"
    assert i18n.t("nothing to fix") == "nothing to fix"


def test_exact_and_template_lookup():
    i18n.load("fr")
    assert i18n.t("nothing to fix") == "rien à corriger"
    assert i18n.t("3 port(s) are listening on 0.0.0.0/:: (publicly accessible).") == \
        "3 port(s) écoutent sur 0.0.0.0/:: (accessibles publiquement)."


def test_a_string_with_no_translation_comes_back_as_it_went_in():
    i18n.load("fr")
    assert i18n.t("something nobody has translated") == "something nobody has translated"
    assert i18n.t("") == ""


def test_captured_fragments_go_through_the_catalogue_too():
    """Otherwise an English fragment lands in the middle of a French sentence."""
    i18n.load("fr")
    translated = i18n.t("The search for world-writable files did not finish")
    assert translated == "La recherche de fichiers inscriptibles par tous n'est pas allée au bout"


def test_values_that_are_not_phrases_pass_through_untouched():
    i18n.load("fr")
    assert "/etc/shadow" in i18n.t("Found 2 user(s) with UID 0 besides root: /etc/shadow")


def test_plural_agrees_only_where_the_language_does():
    i18n.load("en")
    assert i18n.plural("critical", 1) == "critical"
    assert i18n.plural("critical", 4) == "critical"

    i18n.load("fr")
    assert i18n.plural("critical", 1) == "critique"
    assert i18n.plural("critical", 4) == "critiques"
    # A word with no plural in the catalogue falls back to the singular rather
    # than inventing one.
    assert i18n.plural("root", 4) == "root"


# -- what gets translated and what does not ---------------------------------


def _finding():
    return Finding(
        id="NET-006", title="No firewall detected",
        description="No active firewall (UFW, iptables, nftables) was detected.",
        severity=Severity.CRITICAL,
        recommendation="Put a default-deny inbound policy in place, allowing back only what "
                       "this machine serves.",
        steps=["If you did not write it, remove it."],
        commands=["sudo ufw default deny incoming", "sudo ufw enable"],
        module="network",
    )


def test_commands_are_never_translated():
    """A command is the same in every language, and the worst thing to touch."""
    i18n.load("fr")
    translated = i18n.translate_finding(_finding())
    assert translated.commands == ["sudo ufw default deny incoming", "sudo ufw enable"]
    assert translated.title == "Aucun pare-feu détecté"
    assert translated.steps == ["Si ce n'est pas vous qui l'avez écrite, supprimez-la."]


def test_translating_leaves_the_original_alone():
    """The model stays English: it is what the JSON is written from."""
    i18n.load("fr")
    original = _finding()
    i18n.translate_finding(original)
    assert original.title == "No firewall detected"


def test_the_json_stays_english_while_the_report_does_not():
    """A config file, a diff and a pipeline all key on text in the JSON."""
    i18n.load("fr")
    report = AuditReport(hostname="h", os="Linux", audit_date="now", duration_seconds=1.0,
                         findings=[_finding()], score=80,
                         score_breakdown={"network": 80})

    payload = json.dumps(report.to_dict())
    assert "No firewall detected" in payload
    assert "Aucun pare-feu" not in payload

    html = generate_html_report(report)
    assert 'lang="fr"' in html
    assert "Aucun pare-feu détecté" in html
    assert "Rapport d" in html
    # And the commands survive the trip untranslated.
    assert "sudo ufw default deny incoming" in html


# -- the catalogue against the source ---------------------------------------


def test_every_string_the_modules_can_produce_is_translated():
    """The guard against a reworded finding stranding its translation."""
    missing = [text for text in collect() if text not in fr.STRINGS]
    assert not missing, f"{len(missing)} untranslated, first: {missing[:3]}"


def test_no_translation_is_empty_or_a_copy_of_its_key():
    suspect = [key for key, value in fr.STRINGS.items() if not value.strip() or value == key]
    # Words that are spelt the same in both. Listed rather than skipped, so
    # that a real untranslated string cannot hide among them.
    allowed = {"root", "ok", "info", "infos", "machine", "machines", "Machine",
               "Machines", "score", "module", "note", "profile"}
    assert not [key for key in suspect if key not in allowed]


def test_placeholders_survive_translation():
    """A French template with a different number of {} silently reverts to English."""
    mismatched = [
        key for key, value in fr.STRINGS.items()
        if key.count("{}") != value.count("{}")
    ]
    assert not mismatched, mismatched[:3]


def test_named_placeholders_survive_translation():
    for key, value in fr.STRINGS.items():
        for token in ("{count}", "{verb}", "{listed}"):
            assert (token in key) == (token in value), (token, key[:60])
