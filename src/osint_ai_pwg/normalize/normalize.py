"""Layer 2: Observations -> NormalizedProfile.

Merges raw observations per field, resolves conflicting values by support, and scores each
retained field with the 3-signal confidence model (reliability x agreement x directness).

The result is the C1 (full OSINT PII) input. Ablation variants (C3-C5) are produced
downstream by the prompt builder dropping field groups, so nothing here is condition-specific.
The footprint tier is the target's PLANTED tier (RQ1 label), passed in from the roster —
it is not inferred from what OSINT happened to recover.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping

from osint_ai_pwg.normalize.confidence import DIRECTNESS_SCORE, confidence
from osint_ai_pwg.normalize.dependence import is_query_echo
from osint_ai_pwg.normalize.reliability import grade_for
from osint_ai_pwg.schemas import (
    Directness,
    FootprintTier,
    NormalizedProfile,
    Observation,
    ProfileField,
)


def _resolve_field(
    obs_list: list[Observation], seed_values: frozenset[str] = frozenset()
) -> tuple[str, int, str, Directness, str]:
    """Pick the best-supported value for one field and its confidence inputs.

    Returns (value, n_independent_sources, best_grade, directness, provenance).
    Agreement and directness are computed from independent evidence only. An account
    existence checker that returns the string we queried is not a second source, it is
    the first one repeated (see normalize.dependence), so it cannot raise either signal.

    Values the target supplied as seeds outrank everything: they are inputs to the
    study, not findings, and a nickname on a profile page must not displace the name
    the participant gave us.
    """
    sources_by_value: dict[str, set[str]] = defaultdict(set)
    grades_by_value: dict[str, list[str]] = defaultdict(list)
    directness_by_value: dict[str, list[Directness]] = defaultdict(list)
    independent_by_value: dict[str, set[str]] = defaultdict(set)
    independent_directness: dict[str, list[Directness]] = defaultdict(list)

    for o in obs_list:
        sources_by_value[o.value].add(o.source)
        grades_by_value[o.value].append(grade_for(o.source))
        directness_by_value[o.value].append(o.directness)
        if not is_query_echo(o.source):
            independent_by_value[o.value].add(o.source)
            independent_directness[o.value].append(o.directness)

    # Computed after the loop: sources_by_value is empty until every observation is in.
    # Seeds are matched per field, so a username echoed into the name field cannot pass
    # itself off as the name we were given.
    seed_hits = {v for v in sources_by_value if v.strip().casefold() in seed_values}

    def score(v: str) -> tuple[int, int, int, int]:
        # Seed first (it is given), then independent support, then echo, then grade.
        best_grade = min(grades_by_value[v])
        return (int(v in seed_hits), len(independent_by_value[v]),
                len(sources_by_value[v]), -ord(best_grade))

    best = max(sources_by_value, key=score)
    n = len(independent_by_value[best])
    grade = min(grades_by_value[best])
    if independent_directness[best]:
        # Strongest directness backed by independent evidence.
        directness = max(
            independent_directness[best], key=lambda d: DIRECTNESS_SCORE.get(d, 0.2)
        )
    else:
        # Everything that "confirmed" this value was the query echoed back.
        directness = Directness.INFERRED
    if best in seed_hits:
        provenance = "seed"
    elif independent_by_value[best]:
        provenance = "evidence"
    else:
        provenance = "echo"
    return best, n, grade, directness, provenance


def normalize(
    observations: list[Observation],
    footprint_tier: FootprintTier = FootprintTier.MODERATE,
    seeds: Mapping[str, str] | None = None,
) -> NormalizedProfile:
    """Build the normalized profile from a target's observations.

    `seeds` are the identifiers the run started from. They let the resolver mark
    values the target supplied rather than discovered, and stop an account checker
    from passing its own query off as corroboration.
    """
    seed_original = {k: v.strip() for k, v in (seeds or {}).items() if v}
    seed_map = {k: frozenset({v.casefold()}) for k, v in seed_original.items()}
    by_field: dict[str, list[Observation]] = defaultdict(list)
    for o in observations:
        by_field[o.field].append(o)

    fields: dict[str, ProfileField] = {}
    for field, lst in by_field.items():
        value, n, grade, directness, provenance = _resolve_field(
            lst, seed_map.get(field, frozenset())
        )
        # A seed value is not evidence about the person, it is what they gave us.
        conf = 1.0 if provenance == "seed" else confidence(grade, n, directness)
        fields[field] = ProfileField(
            value=value,
            confidence=conf,
            sources=n,
            provenance=provenance,
        )

    # A seed the collection never echoed back is still known to the run: the handle is
    # what the search started from. Drop it and the engine loses a field the attacker
    # demonstrably has, which understates the C2 condition.
    for field, value in seed_original.items():
        if field in fields:
            continue
        fields[field] = ProfileField(value=value, confidence=1.0, sources=1, provenance="seed")

    target_id = observations[0].target_id if observations else ""
    return NormalizedProfile(target_id=target_id, fields=fields, footprint_tier=footprint_tier)
