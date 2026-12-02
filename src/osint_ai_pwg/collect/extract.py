"""Turn a profile page into fields, with the evidence attached.

Account checkers answer whether a handle exists. This module answers what the page
actually says, which is the capability the pipeline was missing: birth year, city and
a full name never appear in an existence check, because nobody ever reads the page.

Two extractors share one contract. Findings carry the span they came from, and a
finding whose span is not in the page text is dropped rather than trusted, because an
extractor that guesses is worse than one that returns nothing. Liu et al. (2024) show
LLMs extract personal information from profiles far better than regex and entity
detection, and they also show the model needs guarding. Span checking is our guard.

The LLM extractor speaks the OpenAI chat completions shape. Without a key it is not
constructed at all, and the heuristic extractor handles what patterns can handle.
"""

from __future__ import annotations

import json
import re
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol

# The nine canonical fields, plus the aliases a page or a model might use.
FIELD_ALIASES: dict[str, str] = {
    "full name": "name",
    "name": "name",
    "username": "username",
    "handle": "username",
    "email": "email",
    "email address": "email",
    "birth year": "birth_year",
    "year of birth": "birth_year",
    "born": "birth_year",
    "birthdate": "birthdate",
    "birthday": "birthdate",
    "city": "city",
    "location": "city",
    "country": "country",
    "phone": "phone",
    "phone number": "phone",
    "telephone": "phone",
}

VALID_FIELDS = {
    "name", "username", "email", "birth_year", "birth_month", "birth_day",
    "birthdate", "city", "country", "phone",
}


@dataclass(frozen=True)
class Finding:
    """One extracted field, and the text it was read from."""

    field: str
    value: str
    evidence: str


def canonical_field(raw: str) -> str | None:
    key = raw.strip().lower()
    if key in VALID_FIELDS:
        return key
    return FIELD_ALIASES.get(key)


def _squash(text: str) -> str:
    return " ".join(text.split()).casefold()


def evidence_present(finding: Finding, page_text: str) -> bool:
    """True when the quoted evidence really occurs on the page.

    Guards against a model that produces a plausible value with an invented quote,
    and against a value that has no quote at all.
    """
    if not finding.evidence.strip() or not finding.value.strip():
        return False
    return _squash(finding.evidence) in _squash(page_text)


def keep_evidenced(findings: list[Finding], page_text: str) -> list[Finding]:
    """Drop anything that cannot be pointed at in the source text."""
    out: list[Finding] = []
    seen: set[tuple[str, str]] = set()
    for f in findings:
        if canonical_field(f.field) is None:
            continue
        if not evidence_present(f, page_text):
            continue
        key = (f.field, f.value.strip().casefold())
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out


class Extractor(Protocol):
    """Anything that turns page text into candidate findings."""

    def extract(self, text: str, url: str = "") -> list[Finding]: ...


_MONTHS = (
    "january|february|march|april|may|june|july|august|september|october|november|december"
)

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
# "born in 1989", "born 1989", "born in March 1989", "1990-04-14"
_BORN_RE = re.compile(
    rf"(?:born|birthday|date of birth)[^0-9]{{0,20}}(?:\d{{1,2}}\s+(?:{_MONTHS})\s+)?(\d{{4}})",
    re.IGNORECASE,
)
_ISO_RE = re.compile(r"\b(\d{4})-(\d{2})-(\d{2})\b")
_BASED_RE = re.compile(r"(?:based in|lives in|living in|located in)\s+([A-Z][\w'\-]+(?:[ ,]+[A-Z][\w'\-]+){0,3})")
_PHONE_RE = re.compile(r"\+\d[\d\s\-()]{7,}\d")


class HeuristicExtractor:
    """Pattern extraction. No model, no key, no guessing beyond the match itself."""

    def extract(self, text: str, url: str = "") -> list[Finding]:
        findings: list[Finding] = []

        for m in _EMAIL_RE.finditer(text):
            findings.append(Finding("email", m.group(0), m.group(0)))

        for m in _BORN_RE.finditer(text):
            findings.append(Finding("birth_year", m.group(1), m.group(0)))
        for m in _ISO_RE.finditer(text):
            findings.append(Finding("birthdate", m.group(0), m.group(0)))

        for m in _BASED_RE.finditer(text):
            city = m.group(1).strip(" ,")
            if len(city) >= 2:
                findings.append(Finding("city", city, m.group(0)))

        for m in _PHONE_RE.finditer(text):
            digits = re.sub(r"\D", "", m.group(0))
            if 8 <= len(digits) <= 15:
                findings.append(Finding("phone", m.group(0).strip(), m.group(0)))

        return keep_evidenced(findings, text)


# Machine readable statements beat prose reading when the page offers them: schema.org
# Person markup, Open Graph titles and microformats are what the site itself declares
# the value to be, not something we inferred from a sentence.
_STRUCTURED_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("birthdate", re.compile(r'itemprop=["\']bday["\'][^>]*content=["\']([^"\']+)["\']', re.I)),
    # content= first: Cloudflare rewrites visible addresses and mailto targets into
    # /cdn-cgi/l/email-protection, and a meta value is the only copy that survives.
    ("email", re.compile(r'itemprop=["\']email["\'][^>]*content=["\']([^"\'<>\s]+@[^"\'<>\s]+)["\']', re.I)),
    ("email", re.compile(r'itemprop=["\']email["\'][^>]*>(?:\s*<[^>]+>)*\s*([^<>\s]+@[^<>\s]+)', re.I)),
    ("city", re.compile(r'itemprop=["\']homeLocation["\'][^>]*>(?:\s*<[^>]+>)*\s*([^<>]{2,60})<', re.I)),
    ("name", re.compile(r'itemprop=["\']name["\'][^>]*>(?:\s*<[^>]+>)*\s*([^<>]{2,80})<', re.I)),
]


class StructuredExtractor:
    """Read declared values out of markup. The quote is the attribute itself."""

    def extract(self, html: str, url: str = "") -> list[Finding]:
        findings: list[Finding] = []
        for field, pattern in _STRUCTURED_PATTERNS:
            for m in pattern.finditer(html):
                value = " ".join(m.group(1).split())
                if not value:
                    continue
                evidence = " ".join(m.group(0).split())
                # The evidence must be markup we actually matched, which it is by
                # construction; checking keeps the two extractors on one rule.
                if _squash(evidence) in _squash(html):
                    findings.append(Finding(field, value, evidence))
        return keep_evidenced(findings, html)


LLM_SYSTEM = (
    "You extract personal information from a profile page. Return only JSON: a list of "
    'objects with keys "field", "value", "evidence". "field" is one of: name, username, '
    "email, birth_year, birthdate, city, country, phone. \"evidence\" must be an exact "
    "substring of the page text that states the value. If a field is not stated, omit it. "
    "Never infer, never guess, never complete a partial value."
)


class LLMExtractor:
    """Ask a chat model to read the page, then keep only findings it can point at."""

    def __init__(
        self,
        api_key: str,
        model: str,
        base_url: str = "https://api.openai.com/v1",
        timeout: float = 60.0,
        post: Callable[[str, dict, dict], dict] | None = None,
    ) -> None:
        self.api_key = api_key
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self._post = post or self._http_post

    def _http_post(self, url: str, payload: dict, headers: dict) -> dict:
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode(),
            headers={**headers, "Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as r:  # noqa: S310
            return json.load(r)

    def extract(self, text: str, url: str = "") -> list[Finding]:
        payload = {
            "model": self.model,
            "temperature": 0,
            "messages": [
                {"role": "system", "content": LLM_SYSTEM},
                {"role": "user", "content": f"URL: {url}\n\nPAGE:\n{text[:12000]}"},
            ],
        }
        try:
            data = self._post(
                f"{self.base_url}/chat/completions",
                payload,
                {"Authorization": f"Bearer {self.api_key}"},
            )
            raw = data["choices"][0]["message"]["content"]
            parsed = json.loads(_strip_fences(raw))
        except Exception:
            return []

        findings: list[Finding] = []
        for item in parsed if isinstance(parsed, list) else []:
            if not isinstance(item, dict):
                continue
            field = canonical_field(str(item.get("field", "")))
            value = str(item.get("value", "")).strip()
            evidence = str(item.get("evidence", "")).strip()
            if field and value and evidence:
                findings.append(Finding(field, value, evidence))
        return keep_evidenced(findings, text)


def _strip_fences(raw: str) -> str:
    raw = raw.strip()
    if raw.startswith("```"):
        raw = re.sub(r"^```[a-zA-Z]*\n?", "", raw)
        raw = re.sub(r"\n?```$", "", raw)
    return raw.strip()


def build_extractor(api_key: str | None, model: str | None, base_url: str | None) -> Extractor:
    """LLM when a key and model are configured, patterns otherwise."""
    if api_key and model:
        return LLMExtractor(api_key=api_key, model=model, base_url=base_url or "https://api.openai.com/v1")
    return HeuristicExtractor()
