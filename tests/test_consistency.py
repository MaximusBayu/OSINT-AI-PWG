"""Cross-field consistency: a profile must not claim Amsterdam, Canada."""

from __future__ import annotations

from osint_ai_pwg.normalize.consistency import find_conflicts


def test_city_naming_one_country_and_a_different_country_field() -> None:
    conflicts = find_conflicts({
        "city": "Amsterdam, The Netherlands",
        "country": "Canada",
    })
    assert len(conflicts) == 1
    assert "netherlands" in conflicts[0]


def test_city_and_country_agreeing() -> None:
    assert find_conflicts({"city": "Bandung, Indonesia", "country": "Indonesia"}) == []
    assert find_conflicts({"city": "Amsterdam", "country": "Netherlands"}) == []
    assert find_conflicts({"city": "Bandung", "country": "Indonesia"}) == []


def test_birthdate_and_birth_year_disagreeing() -> None:
    conflicts = find_conflicts({"birthdate": "1989-04-14", "birth_year": "1990"})
    assert len(conflicts) == 1 and "1989" in conflicts[0]


def test_impossible_month() -> None:
    assert find_conflicts({"birth_month": "13"})


def test_empty_profile_has_no_conflicts() -> None:
    assert find_conflicts({}) == []
