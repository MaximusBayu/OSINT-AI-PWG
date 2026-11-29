"""Fediverse collectors: Bluesky and Mastodon profiles are readable without a session."""

from __future__ import annotations

from osint_ai_pwg.collect.tools.fediverse import BlueskyCollector, MastodonCollector


def _bluesky(description: str = "Backend engineer based in Bandung. Born in 1995."):
    def fetch(url: str) -> dict:
        assert "actor=rina.bsky.social" in url
        return {"displayName": "Rina W", "description": description, "handle": "rina.bsky.social"}
    return BlueskyCollector(fetcher=fetch)


def test_bluesky_reads_name_and_bio() -> None:
    obs = {o.field: o.value for o in _bluesky().collect("t11", {"username": "rina"})}
    assert obs["name"] == "Rina W"
    assert obs["city"].startswith("Bandung")
    assert obs["birth_year"] == "1995"


def test_bluesky_missing_handle_returns_nothing() -> None:
    assert _bluesky().collect("t11", {}) == []


def test_bluesky_failure_is_silent() -> None:
    def boom(url):
        raise OSError("no route")

    assert BlueskyCollector(fetcher=boom).collect("t11", {"username": "rina"}) == []


def test_mastodon_reads_labelled_fields() -> None:
    def fetch(url: str) -> dict:
        if "mastodon.social" not in url:
            raise OSError("unreachable")
        return {
            "id": "1",
            "url": "https://mastodon.social/@rina",
            "display_name": "Rina Wati",
            "note": "<p>Backend engineer</p>",
            "fields": [
                {"name": "Location", "value": "Bandung, Indonesia"},
                {"name": "Birthday", "value": "1995-03-11"},
                {"name": "Website", "value": "https://rina.example"},
            ],
        }

    obs = {o.field: o.value for o in MastodonCollector(fetcher=fetch).collect("t11", {"username": "rina"})}
    assert obs["name"] == "Rina Wati"
    assert obs["city"] == "Bandung, Indonesia"
    assert obs["birthdate"] == "1995-03-11"


def test_mastodon_stops_at_first_instance_that_has_the_account() -> None:
    calls: list[str] = []

    def fetch(url: str) -> dict:
        calls.append(url)
        if "mastodon.social" in url:
            raise OSError("unreachable")
        return {"id": "2", "url": "https://mstdn.social/@rina", "display_name": "Rina",
                "note": "", "fields": []}

    MastodonCollector(fetcher=fetch).collect("t11", {"username": "rina"})
    assert len(calls) == 2
