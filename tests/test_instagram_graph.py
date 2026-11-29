"""Instagram Graph API client: business_discovery only, and only public fields."""

from __future__ import annotations

from osint_ai_pwg.collect.registry import build_collectors
from osint_ai_pwg.collect.tools.instagram_graph import (
    InstagramGraphCollector,
    exchange_for_long_lived_token,
)

PROFILE = {
    "business_discovery": {
        "username": "rina.makes",
        "name": "Rina Wati",
        "biography": "Backend engineer based in Bandung. Born in 1995.",
        "followers_count": 812,
        "media_count": 44,
        "website": "https://rina.example",
    }
}


def test_reads_public_fields_and_bio() -> None:
    seen: list[str] = []

    def fetch(url: str) -> dict:
        seen.append(url)
        return PROFILE

    c = InstagramGraphCollector(token="t", ig_user_id="1784", fetcher=fetch)
    obs = {o.field: o.value for o in c.collect("t11", {"username": "rina.makes"})}
    assert obs["username"] == "rina.makes"
    assert obs["name"] == "Rina Wati"
    assert obs["city"].startswith("Bandung")
    assert obs["birth_year"] == "1995"
    assert "business_discovery.username(rina.makes)" in seen[0]
    assert "access_token=t" in seen[0]


def test_no_token_means_no_calls() -> None:
    def fetch(url: str) -> dict:
        raise AssertionError("should not be called")

    assert InstagramGraphCollector(token="", ig_user_id="1784", fetcher=fetch).collect("t", {"username": "x"}) == []


def test_missing_profile_is_empty_not_an_error() -> None:
    c = InstagramGraphCollector(token="t", ig_user_id="1784", fetcher=lambda url: {"id": "1784"})
    assert c.collect("t11", {"username": "nobody"}) == []


def test_error_payload_is_swallowed() -> None:
    def boom(url):
        raise OSError("graph unreachable")

    assert InstagramGraphCollector(token="t", ig_user_id="1784", fetcher=boom).collect("t", {"username": "x"}) == []


def test_long_lived_exchange_uses_the_right_grant() -> None:
    seen: list[str] = []

    def fetch(url: str) -> dict:
        seen.append(url)
        return {"access_token": "long", "expires_in": 5_184_000}

    assert exchange_for_long_lived_token("app", "secret", "short", fetch=fetch) == "long"
    assert "grant_type=fb_exchange_token" in seen[0]
    assert "fb_exchange_token=short" in seen[0]


def test_collector_is_registered_only_when_configured() -> None:
    names = {c.name for c in build_collectors(region=None)}
    assert "instagram-graph" not in names
    names = {c.name for c in build_collectors(region=None, instagram_token="t", instagram_user_id="1")}
    assert "instagram-graph" in names
