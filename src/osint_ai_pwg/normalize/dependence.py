"""Which observations are actual evidence, and which are the query coming back.

A truth discovery system assumes sources are independent: ten sources agreeing means
more than one source agreeing. Dong, Berti-Equille and Srivastava (2009) show what
happens when that assumption fails, a false value spreads by copying and majority vote
makes it look true.

Account existence checkers are the degenerate case. Sherlock, Maigret, Nexfil and
Holehe are handed a username or an address and asked whether it exists somewhere. When
they answer yes, the value they report is the value we gave them. Twenty platform hits
are not twenty corroborations, they are one lookup repeated, and counting them as
agreement drives the confidence model to its ceiling without adding a single fact.

Dependence here is exact rather than inferred, so it can be detected from the source
name. Observations from these tools are still kept, they tell us where to look next,
but they are excluded from the agreement count and cannot raise directness above
inferred.
"""

from __future__ import annotations

# Tools that answer "does this string exist" rather than "what does this page say".
ECHO_TOOLS: frozenset[str] = frozenset({"sherlock", "maigret", "nexfil", "holehe", "h8mail"})

# SpiderFoot modules with the same property: account presence, or a name guessed from
# the username rather than read off a page.
ECHO_MODULES: frozenset[str] = frozenset({"sfp_accounts", "sfp_names", "sfp_gravatar", "sfp_email"})


def tool_name(source: str) -> str:
    """'sherlock:twitter' -> 'sherlock'."""
    return source.split(":", 1)[0].strip().lower()


def is_query_echo(source: str) -> bool:
    """True when the collection method can only return the query it was given.

    Dependence is a property of the method, not of the value. A profile page that
    states a name matching our seed is independent evidence; a service that answers
    "does this username exist" is not, whatever it prints.
    """
    tool = tool_name(source)
    if tool in ECHO_TOOLS:
        return True
    return tool == "spiderfoot" and source.split(":", 1)[-1].strip().lower() in ECHO_MODULES
