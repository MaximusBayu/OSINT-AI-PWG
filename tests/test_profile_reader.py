"""Profile reading: pages are read, findings must be quotable, junk is dropped."""

from __future__ import annotations

import json

from osint_ai_pwg.collect.extract import (
    Finding,
    HeuristicExtractor,
    LLMExtractor,
    evidence_present,
    keep_evidenced,
)
from osint_ai_pwg.collect.tools.profile_reader import ProfileReaderCollector, html_to_text
from osint_ai_pwg.normalize.dependence import is_query_echo

PAGE = """
<html><head><title>Rina</title><script>var x = "rina@evil.example";</script></head>
<body>
  <h1>Rina Wati</h1>
  <p>Backend engineer based in Bandung, Indonesia.</p>
  <p>Born in March 1995. Reach me at rina.wati@example.org.</p>
</body></html>
"""


def test_html_to_text_drops_scripts() -> None:
    text = html_to_text(PAGE)
    assert "Rina Wati" in text
    assert "rina@evil.example" not in text, "script contents are not page text"
    assert "<" not in text


def test_heuristic_finds_year_city_email() -> None:
    findings = {f.field: f for f in HeuristicExtractor().extract(html_to_text(PAGE))}
    assert findings["birth_year"].value == "1995"
    assert findings["city"].value.startswith("Bandung")
    assert findings["email"].value == "rina.wati@example.org"
    for f in findings.values():
        assert evidence_present(f, html_to_text(PAGE))


def test_unquotable_findings_are_dropped() -> None:
    text = html_to_text(PAGE)
    findings = [
        Finding("birth_year", "1995", "Born in March 1995"),
        Finding("birth_year", "1980", "Born in 1980"),          # not on the page
        Finding("city", "Jakarta", ""),                          # no evidence at all
        Finding("shoe_size", "42", "Born in March 1995"),        # not a PII field
    ]
    kept = keep_evidenced(findings, text)
    assert [(f.field, f.value) for f in kept] == [("birth_year", "1995")]


def test_llm_extractor_keeps_only_quoted_findings() -> None:
    text = html_to_text(PAGE)

    def fake_post(url, payload, headers):
        body = {
            "choices": [{
                "message": {"content": json.dumps([
                    {"field": "birth year", "value": "1995", "evidence": "Born in March 1995"},
                    {"field": "city", "value": "Jakarta", "evidence": "lives in Jakarta"},
                ])}
            }]
        }
        return body

    extractor = LLMExtractor(api_key="x", model="m", post=fake_post)
    kept = extractor.extract(text, "https://example.org/rina")
    assert [(f.field, f.value) for f in kept] == [("birth_year", "1995")]


def test_collector_emits_observations_with_url_and_stated_directness() -> None:
    collector = ProfileReaderCollector(
        templates={"aboutme": "https://about.me/{username}"}, fetcher=lambda url: PAGE,
    )
    obs = collector.collect("t11", {"username": "rina"})
    fields = {o.field for o in obs}
    assert {"birth_year", "city", "email"} <= fields
    for o in obs:
        assert o.directness.value == "stated"
        assert o.url == "https://about.me/rina"
        assert o.source.startswith("profile-reader:")


def test_reader_failure_is_silent_and_empty() -> None:
    def boom(url):
        raise OSError("no route to host")

    collector = ProfileReaderCollector(templates={"aboutme": "https://about.me/{username}"}, fetcher=boom)
    assert collector.collect("t11", {"username": "rina"}) == []


def test_reader_is_not_query_echo() -> None:
    assert not is_query_echo("profile-reader:aboutme")


def test_explicit_profile_url_is_read() -> None:
    """A planted page has no username template, so the run must be able to name it."""
    seen: list[str] = []

    def fetcher(url: str) -> str:
        seen.append(url)
        return PAGE

    collector = ProfileReaderCollector(templates={}, fetcher=fetcher)
    obs = collector.collect("t11", {"username": "rina", "profile_urls": "https://rina.example/about"})
    assert seen == ["https://rina.example/about"]
    assert {o.field for o in obs} >= {"birth_year", "city"}
    assert all(o.url == "https://rina.example/about" for o in obs)
