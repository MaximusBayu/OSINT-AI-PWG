"""Catch profiles that contradict themselves before they become prompts.

The resolver picks each field independently, so nothing checks that the fields agree
with each other. RH's profile read city "Amsterdam, The Netherlands" and country
"Canada" from different sources, and both were kept, because neither field knew the
other existed.

A contradiction is not resolved here. Choosing between two sourced values would be a
guess, and the guess would be invisible. The conflict is reported instead, so a prompt
built from a contradictory profile can be recognised as such.
"""

from __future__ import annotations

import re

# Country names that commonly appear inside a city string, e.g. "Amsterdam, Netherlands".
COUNTRY_IN_CITY = (
    "netherlands", "indonesia", "germany", "france", "spain", "italy", "poland",
    "canada", "united states", "usa", "united kingdom", "uk", "england", "scotland",
    "ireland", "australia", "india", "singapore", "malaysia", "japan", "china",
    "south korea", "brazil", "mexico", "russia", "ukraine", "turkey", "egypt",
    "south africa", "nigeria", "kenya", "sweden", "norway", "denmark", "finland",
    "belgium", "switzerland", "austria", "portugal", "greece", "czechia", "romania",
)


def _norm(value: str) -> str:
    return re.sub(r"[^a-z ]", " ", value.casefold())


def _country_mentioned(city: str) -> str | None:
    city_text = _norm(city)
    for country in COUNTRY_IN_CITY:
        if re.search(rf"\b{re.escape(country)}\b", city_text):
            return country
    return None


def find_conflicts(values: dict[str, str]) -> list[str]:
    """Report fields that cannot all be true at once.

    Args:
        values: field name to normalized value, for the fields a profile actually has.
    """
    conflicts: list[str] = []

    city = values.get("city")
    country = values.get("country")
    if city and country:
        mentioned = _country_mentioned(city)
        country_text = _norm(country).strip()
        if mentioned and mentioned not in country_text:
            conflicts.append(f"city names {mentioned} but country says {country!r}")
        elif not mentioned and country_text and country_text not in _norm(city):
            # Nothing proves a contradiction here, only that the city does not confirm
            # the country. That is not worth reporting.
            pass

    year = values.get("birthdate") or values.get("birth_year")
    if values.get("birthdate") and values.get("birth_year"):
        iso_year = values["birthdate"][:4]
        if iso_year.isdigit() and iso_year != values["birth_year"].strip():
            conflicts.append(
                f"birthdate {values['birthdate']!r} disagrees with birth_year "
                f"{values['birth_year']!r}"
            )

    month = values.get("birth_month")
    if month:
        digits = re.sub(r"\D", "", month)
        if digits and not 1 <= int(digits) <= 12:
            conflicts.append(f"birth_month {month!r} is not a month")

    return conflicts
