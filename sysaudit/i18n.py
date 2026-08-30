"""Speaking the language the machine is set to.

The catalogue is keyed by the English text itself rather than by an invented
symbol. That is a deliberate trade: it means the source stays readable — a
check says what it says, in place, with no indirection to follow — and it means
the catalogue can fall out of step the moment somebody rewords a finding.
scripts/extract_strings.py reads the module sources and the test suite compares
what it finds against what the catalogue holds, so falling out of step is a
failing build rather than a sentence that quietly reverts to English.

A sentence with a number in it is stored as a template with {} where the value
goes. At the point this runs the number is already in the string, so the
English template is compiled to a regex, matched against what the check
produced, and the captured pieces are put back into the French one. Anything
that does not match comes back as it went in, which is English and is correct.

Translation happens on the way out, in the terminal and in the HTML report, and
not in the model. The JSON stays English on purpose: a config file, a diff and
a pipeline all key on text in it, and a report that changed language with the
machine's locale would quietly stop matching.
"""

from __future__ import annotations

import importlib
import os
import re

from .host import IS_WINDOWS

DEFAULT_LANGUAGE = "en"

# English is the language the source is written in, so it has no catalogue.
LANGUAGES = ("en", "fr")

# The primary language of a Windows LANGID, for the languages spoken here.
# Windows sets none of the environment variables the rest of the world uses.
WINDOWS_PRIMARY_LANGUAGES = {0x09: "en", 0x0C: "fr"}

# In order. The first one that names a language wins, and SYSAUDIT_LANG is
# first so that a single run can be forced without changing the environment
# every command in the shell inherits.
LANGUAGE_VARIABLES = ("SYSAUDIT_LANG", "LC_ALL", "LC_MESSAGES", "LANG", "LANGUAGE")

_language = DEFAULT_LANGUAGE
_exact: dict[str, str] = {}
_templates: list[tuple[re.Pattern, str]] = []


def _normalise(value: str) -> str | None:
    """A language out of a locale string, or None if it does not name one.

    "fr_FR.UTF-8" is French. "C" and "POSIX" are not a language, they are the
    absence of a preference, and treating them as English would stop the search
    before it reached a variable that did name one.
    """
    text = str(value or "").strip()
    if not text or text.upper() in ("C", "POSIX", "C.UTF-8"):
        return None

    # LANGUAGE holds a priority list: fr:en:C.
    text = text.split(":")[0]
    code = text.split(".")[0].split("_")[0].split("-")[0].lower()
    return code if code in LANGUAGES else None


def _windows_language() -> str | None:
    try:
        import ctypes

        langid = ctypes.windll.kernel32.GetUserDefaultUILanguage()
    except (AttributeError, OSError, ValueError):
        return None
    return WINDOWS_PRIMARY_LANGUAGES.get(langid & 0x3FF)


def detect() -> str:
    """The language this machine is set to, or English when it is not one spoken here."""
    for name in LANGUAGE_VARIABLES:
        code = _normalise(os.environ.get(name, ""))
        if code:
            return code

    if IS_WINDOWS:
        # Only after the variables, because somebody who set LANG on Windows
        # did it on purpose.
        code = _windows_language()
        if code:
            return code

    return DEFAULT_LANGUAGE


def _compile(template: str) -> re.Pattern:
    parts = [re.escape(part) for part in template.split("{}")]
    # Non-greedy, and anchored at both ends, so the pieces are the values and
    # not whatever else happens to fit.
    return re.compile("(.+?)".join(parts), re.S)


def _fill(template: str, values: tuple[str, ...]) -> str | None:
    parts = template.split("{}")
    if len(parts) - 1 != len(values):
        return None

    filled = parts[0]
    for value, part in zip(values, parts[1:]):
        filled += value + part
    return filled


def load(language: str) -> None:
    """Make this the language everything is printed in."""
    global _language, _exact, _templates

    language = language if language in LANGUAGES else DEFAULT_LANGUAGE
    _language = language
    _exact = {}
    _templates = []

    if language == DEFAULT_LANGUAGE:
        return

    try:
        catalogue = importlib.import_module(f".locales.{language}", package=__package__)
    except ImportError:
        # A language named in LANGUAGES with no file behind it is a packaging
        # mistake, and English is the right thing to do about it here.
        _language = DEFAULT_LANGUAGE
        return

    for english, translated in getattr(catalogue, "STRINGS", {}).items():
        if not translated:
            continue
        if "{}" in english:
            _templates.append((_compile(english), translated))
        else:
            _exact[english] = translated

    # Longest first, so a template that is a prefix of another cannot take a
    # sentence that belongs to the longer one.
    _templates.sort(key=lambda entry: -len(entry[0].pattern))


def language() -> str:
    return _language


def language_name(code: str | None = None) -> str:
    code = code or _language
    if code == DEFAULT_LANGUAGE:
        return "English"
    try:
        return getattr(importlib.import_module(f".locales.{code}", package=__package__), "NAME", code)
    except ImportError:
        return code


def t(text: str) -> str:
    """One string in the active language, or unchanged when there is no translation."""
    if not text or _language == DEFAULT_LANGUAGE:
        return text

    translated = _exact.get(text)
    if translated is not None:
        return translated

    for pattern, template in _templates:
        match = pattern.fullmatch(text)
        if match:
            # The captured pieces go through the catalogue too. Usually they are
            # a count or a path and nothing matches, which is what should happen.
            # Sometimes one is a phrase the check built the sentence around —
            # "the search for world-writable files did not finish" — and leaving
            # it as it was would put an English fragment in a French sentence.
            values = tuple(_exact.get(value, value) for value in match.groups())
            filled = _fill(template, values)
            if filled is not None:
                return filled

    return text


def plural(text: str, count: int) -> str:
    """A word that agrees in number, in the languages where it has to.

    English adjectives do not agree: "1 critical" and "2 critical" are both
    right, so there is nothing to look up and the singular is the answer. The
    key for the plural is the English word with an s on the end, which is not a
    word English uses here and so cannot collide with one that is.
    """
    if count == 1:
        return t(text)

    key = text + "s"
    translated = t(key)
    return translated if translated != key else t(text)


def translate_finding(finding):
    """A copy of one finding with its prose translated and its commands left alone.

    A copy, because the report and the terminal both translate on the way out
    and the model behind them stays English: it is what the JSON is written
    from, and what a config file and a diff key on.

    Commands are never touched. A command is the same in every language, and
    translating one would be the worst thing this file could do.
    """
    if _language == DEFAULT_LANGUAGE:
        return finding

    from dataclasses import replace

    return replace(
        finding,
        title=t(finding.title),
        description=t(finding.description),
        recommendation=t(finding.recommendation),
        steps=[t(step) for step in finding.steps],
    )


def translate_report(report):
    """A copy of the report with every finding translated."""
    if _language == DEFAULT_LANGUAGE:
        return report

    from dataclasses import replace

    return replace(report, findings=[translate_finding(f) for f in report.findings])
