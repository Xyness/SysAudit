"""CVSS vectors to a base score.

OSV hands back the vector rather than the number: an advisory's severity entry
holds `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` and expects the reader to
do the arithmetic. Reading a float out of that string finds nothing, and a
severity that quietly defaults to the bottom of the scale turns a remote root
hole into a low finding, so the arithmetic is here.

v3.0 and v3.1 share a formula and both are implemented. v2 is still attached to
older advisories and has its own. v4 does not have a formula at all — it scores
off a published lookup table — so it comes back as None and the caller reports
it as unrated rather than guessing.
"""

from __future__ import annotations

import math

# CVSS v3.1, section 7.1. Privileges Required is read from two tables because
# its weight depends on Scope: a changed scope makes low privileges worth more.
_V3_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_V3_AC = {"L": 0.77, "H": 0.44}
_V3_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_V3_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.50}
_V3_UI = {"N": 0.85, "R": 0.62}
_V3_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}

# CVSS v2, section 3.2.1.
_V2_AV = {"L": 0.395, "A": 0.646, "N": 1.0}
_V2_AC = {"H": 0.35, "M": 0.61, "L": 0.71}
_V2_AU = {"M": 0.45, "S": 0.56, "N": 0.704}
_V2_CIA = {"N": 0.0, "P": 0.275, "C": 0.660}


def parse_vector(vector: str) -> dict[str, str]:
    """A CVSS vector string as a mapping. Anything unparseable comes back empty."""
    metrics: dict[str, str] = {}
    for part in str(vector).strip().split("/"):
        key, _, value = part.partition(":")
        if key and value:
            metrics[key.strip().upper()] = value.strip().upper()
    return metrics


def _roundup(value: float) -> float:
    """CVSS v3.1's own rounding, which is not round-half-up.

    The specification defines it against integer arithmetic precisely so that
    two implementations agree on the boundaries, and a plain round() disagrees
    with it on scores like 8.55.
    """
    scaled = int(round(value * 100000))
    if scaled % 10000 == 0:
        return scaled / 100000.0
    return (math.floor(scaled / 10000) + 1) / 10.0


def _score_v3(metrics: dict[str, str]) -> float | None:
    scope_changed = metrics.get("S") == "C"

    try:
        av = _V3_AV[metrics["AV"]]
        ac = _V3_AC[metrics["AC"]]
        pr = (_V3_PR_CHANGED if scope_changed else _V3_PR_UNCHANGED)[metrics["PR"]]
        ui = _V3_UI[metrics["UI"]]
        conf = _V3_CIA[metrics["C"]]
        integ = _V3_CIA[metrics["I"]]
        avail = _V3_CIA[metrics["A"]]
    except KeyError:
        # A missing or misspelt base metric means this is not a complete base
        # vector, and half of one does not score.
        return None

    iss = 1 - ((1 - conf) * (1 - integ) * (1 - avail))
    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss

    if impact <= 0:
        return 0.0

    exploitability = 8.22 * av * ac * pr * ui
    total = impact + exploitability
    if scope_changed:
        total *= 1.08

    return _roundup(min(total, 10.0))


def _score_v2(metrics: dict[str, str]) -> float | None:
    try:
        av = _V2_AV[metrics["AV"]]
        ac = _V2_AC[metrics["AC"]]
        au = _V2_AU[metrics["AU"]]
        conf = _V2_CIA[metrics["C"]]
        integ = _V2_CIA[metrics["I"]]
        avail = _V2_CIA[metrics["A"]]
    except KeyError:
        return None

    impact = 10.41 * (1 - (1 - conf) * (1 - integ) * (1 - avail))
    exploitability = 20 * av * ac * au
    f_impact = 0.0 if impact == 0 else 1.176

    return round(((0.6 * impact) + (0.4 * exploitability) - 1.5) * f_impact, 1)


def base_score(score: str) -> float | None:
    """The base score behind an OSV severity entry, or None if it has none.

    Accepts a bare number as well as a vector, because a handful of advisory
    sources put the number in the field the specification reserves for the
    vector.
    """
    if score is None:
        return None

    text = str(score).strip()
    if not text:
        return None

    try:
        value = float(text)
    except ValueError:
        pass
    else:
        return value if 0.0 <= value <= 10.0 else None

    metrics = parse_vector(text)
    version = metrics.get("CVSS", "")

    if version.startswith("4"):
        # v4 scores off a lookup table rather than a formula. Guessing at it
        # would be worse than saying it was not rated.
        return None
    if version.startswith("3") or ("S" in metrics and "PR" in metrics):
        return _score_v3(metrics)
    if "AU" in metrics:
        return _score_v2(metrics)
    return None


def severity_from_score(score: float | None) -> str:
    """The four levels the rest of the tool speaks, from a base score.

    The boundaries are the ones the specification publishes, except that a
    score of exactly zero is None rather than Low: it means the advisory scored
    the vulnerability as having no impact.
    """
    if score is None:
        return "UNKNOWN"
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0.0:
        return "LOW"
    return "UNKNOWN"
