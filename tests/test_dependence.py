"""Tests for query echo: evidence that repeats the question instead of answering it.

The confidence model is an agreement model, and agreement models assume independent
sources. Account existence checkers break that assumption by construction, so their
observations must not raise agreement or directness.
"""

from __future__ import annotations

from osint_ai_pwg.collect.base import Collector
from osint_ai_pwg.collect.orchestrator import collect_target
from osint_ai_pwg.normalize.dependence import is_query_echo, tool_name
from osint_ai_pwg.normalize.normalize import normalize
from osint_ai_pwg.schemas import Observation


def _obs(field: str, value: str, source: str) -> Observation:
    return Observation("t01", field, value=value, source=source, group=_group(field))


def _group(field: str):
    from osint_ai_pwg.schemas import FieldGroup

    return FieldGroup.IDENTITY


def test_tool_name() -> None:
    assert tool_name("nexfil:github.com") == "nexfil"
    assert tool_name("spiderfoot:sfp_names") == "spiderfoot"


def test_account_checkers_are_echo() -> None:
    for source in (
        "sherlock:twitter",
        "maigret:github",
        "nexfil:f3.cool",
        "holehe:en.gravatar.com",
        "h8mail:breach",
        "spiderfoot:sfp_accounts",
        "spiderfoot:sfp_names",
        "spiderfoot:sfp_gravatar",
    ):
        assert is_query_echo(source), source


def test_content_sources_are_not_echo() -> None:
    for source in (
        "github_api:user",
        "instaloader:profile",
        "toutatis:profile",
        "theharvester:bing",
        "tavily:search",
        "ghunt:profile",
        "demo:twitter",
    ):
        assert not is_query_echo(source), source


def test_echo_only_field_cannot_reach_high_confidence() -> None:
    """Thirty sherlock hits are one lookup, not thirty sources."""
    obs = [_obs("username", "rina48", f"sherlock:site{i}") for i in range(30)]
    prof = normalize(obs)
    username = prof.fields["username"]
    assert username.value == "rina48"
    assert username.sources == 0, "no independent source reported this value"
    assert username.confidence < 0.4, "echo alone must not look credible"


def test_one_independent_source_beats_thirty_echoes() -> None:
    echo = [_obs("name", "Rina", f"sherlock:site{i}") for i in range(30)]
    with_page = normalize([*echo, _obs("name", "Rina", "github_api:user")])
    assert with_page.fields["name"].sources == 1
    assert with_page.fields["name"].confidence > normalize(echo).fields["name"].confidence


def test_independent_value_outranks_echoed_value() -> None:
    """The address we searched for should lose to one read off a page."""
    obs = [
        _obs("email", "queried@x", "holehe:twitter.com"),
        _obs("email", "queried@x", "holehe:spotify.com"),
        _obs("email", "stated@x", "github_api:user"),
    ]
    assert normalize(obs).fields["email"].value == "stated@x"


class _Ok(Collector):
    name = "ok_tool"

    def collect(self, target_id, seed):
        return [Observation(target_id, "username", value=seed["username"],
                            source="nexfil:github.com", group=_group("username"))]


class _Broken(Collector):
    name = "broken_tool"

    def collect(self, target_id, seed):
        raise RuntimeError("binary not found")


def test_orchestrator_records_each_collector() -> None:
    """A crashed collector must leave a trace, not just an empty list."""
    status: dict[str, dict] = {}
    obs = collect_target("t01", {"username": "rina48"}, [_Ok(), _Broken()], timeout_s=10,
                         status_sink=status)
    assert len(obs) == 1
    assert status["ok_tool"]["status"] == "ok"
    assert status["ok_tool"]["observations"] == 1
    assert status["broken_tool"]["status"] == "error"
    assert "RuntimeError" in status["broken_tool"]["error"]


def test_seed_value_wins_over_a_nickname_on_a_page() -> None:
    """A GitHub display name must not displace the name the participant gave us."""
    obs = [
        _obs("name", "Maximus Bayu Proudiasto", "nexfil:github.com"),
        _obs("name", "Yura", "profile-reader:github"),
    ]
    prof = normalize(obs, seeds={"name": "Maximus Bayu Proudiasto"})
    assert prof.fields["name"].value == "Maximus Bayu Proudiasto"
    assert prof.fields["name"].provenance == "seed"
    assert prof.fields["name"].confidence == 1.0


def test_discovered_value_is_labelled_evidence() -> None:
    prof = normalize([_obs("city", "Bandung", "profile-reader:github")])
    assert prof.fields["city"].provenance == "evidence"
    assert prof.fields["city"].confidence < 1.0


def test_echo_only_value_is_labelled_echo() -> None:
    prof = normalize([_obs("username", "rina48", "sherlock:github")])
    assert prof.fields["username"].provenance == "echo"
