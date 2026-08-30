"""How one OSV advisory becomes a severity.

The rating used to fall through to LOW whenever an advisory carried a CVSS
vector and no database label, which is most of them, so a remote root hole came
out of the report as something to tidy up when convenient.
"""

from sysaudit.modules.cve import rate


def test_database_label_wins():
    assert rate({"database_specific": {"severity": "moderate"}}) == "MODERATE"
    assert rate({"database_specific": {"severity": "CRITICAL"}}) == "CRITICAL"


def test_unrecognised_database_label_falls_through_to_the_vector():
    vuln = {
        "database_specific": {"severity": "SEVERE"},
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
    }
    assert rate(vuln) == "CRITICAL"


def test_cvss_vector_is_computed_not_defaulted():
    vuln = {"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}
    assert rate(vuln) == "CRITICAL"


def test_worst_vector_wins_when_several_are_attached():
    vuln = {"severity": [
        {"type": "CVSS_V2", "score": "AV:L/AC:H/Au:N/C:P/I:N/A:N"},
        {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
    ]}
    assert rate(vuln) == "CRITICAL"


def test_unratable_is_unknown_rather_than_low():
    assert rate({}) == "UNKNOWN"
    assert rate({"severity": []}) == "UNKNOWN"
    assert rate({"severity": [{"type": "CVSS_V4", "score": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}]}) == "UNKNOWN"
    assert rate({"severity": ["not a dict"]}) == "UNKNOWN"
