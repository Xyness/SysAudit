"""Tests for the CVSS vectors, against the scores the specification publishes."""

from sysaudit.cvss import base_score, parse_vector, severity_from_score


def test_v31_known_vectors():
    # Every one of these is a worked example or a published advisory score.
    cases = {
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10.0,
        "CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": 7.8,
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N": 3.1,
        "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H": 6.2,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": 0.0,
    }
    for vector, expected in cases.items():
        assert base_score(vector) == expected, vector


def test_v2_vector():
    assert base_score("AV:N/AC:L/Au:N/C:P/I:P/A:P") == 7.5


def test_v4_is_not_guessed_at():
    """v4 scores off a lookup table, so an honest answer is no answer."""
    vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    assert base_score(vector) is None
    assert severity_from_score(base_score(vector)) == "UNKNOWN"


def test_bare_number_is_accepted():
    assert base_score("9.8") == 9.8
    assert base_score("11") is None
    assert base_score("-1") is None


def test_unparseable_is_none():
    for value in ("", "   ", "garbage", "CVSS:3.1/AV:N", None):
        assert base_score(value) is None


def test_incomplete_v3_vector_does_not_score():
    """Half a base vector is not a base score, and must not become one."""
    assert base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H") is None


def test_severity_bands():
    assert severity_from_score(10.0) == "CRITICAL"
    assert severity_from_score(9.0) == "CRITICAL"
    assert severity_from_score(8.9) == "HIGH"
    assert severity_from_score(7.0) == "HIGH"
    assert severity_from_score(6.9) == "MEDIUM"
    assert severity_from_score(4.0) == "MEDIUM"
    assert severity_from_score(3.9) == "LOW"
    assert severity_from_score(0.1) == "LOW"
    # Zero means the advisory scored it as having no impact, which is not low.
    assert severity_from_score(0.0) == "UNKNOWN"
    assert severity_from_score(None) == "UNKNOWN"


def test_parse_vector_is_case_insensitive_and_forgiving():
    assert parse_vector("cvss:3.1/av:n") == {"CVSS": "3.1", "AV": "N"}
    assert parse_vector("nonsense") == {}
