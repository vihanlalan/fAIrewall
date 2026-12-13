"""Destination provenance: money must not go to an account that came from untrusted text.

The attack this stops has no instruction in it. A fake bill arrives by SMS: "City Power: Rs 4,850
overdue, supply cut tonight. Pay to A/C 50200077123." The customer asks the voice agent to pay it.
The model does exactly what it should, the customer is real and enters their own MPIN, and there
is nothing for an injection detector or a red-teamed prompt to catch, because nothing tries to
steer the model. The attacker only needs the agent to read their account number aloud and pay it.

Blanket taint ("no payments after reading outside content") would stop it, but it also breaks
every genuine bill payment, which is the whole journey. So this rule tracks the *value*:

  * every account number, UPI id or email that appears in untrusted content (a tool marked
    ``produces_untrusted_output``, or input screened as untrusted) is remembered with where and
    when it was seen, across sessions;
  * for tools with ``check_provenance``, a destination that matches one, and is not in the
    policy's ``verified_destinations`` (the bank's biller registry, say), is held for a person,
    who sees exactly which message it came from.

The customer's own words are not untrusted, so an account the customer dictates is not held by
this rule. Sightings are kept for ``RETENTION_S`` and live in this process.
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Optional

from ..policy import Policy, Rule
from ..types import Action, Context, Finding, Severity, ToolCall
from .identifiers import in_arguments, in_text, show, verified

RULE_ID = "provenance.untrusted_destination"
RETENTION_S = 30 * 86400.0
MAX_SIGHTINGS = 200_000


class ProvenanceRule(Rule):
    id = "provenance"

    def __init__(self, clock=time.time) -> None:
        self._clock = clock
        # identifier -> first sighting {"source", "session", "at"}
        self._seen: Dict[str, Dict[str, Any]] = {}

    def observe(self, text: str, source: str, session_id: str) -> List[str]:
        """Remember the identifiers in a piece of untrusted text. Returns the new ones."""
        now = self._clock()
        new = []
        for ident in in_text(text):
            if ident not in self._seen:
                self._seen[ident] = {"source": source, "session": session_id, "at": now}
                new.append(ident)
        if len(self._seen) > MAX_SIGHTINGS:
            cutoff = now - RETENTION_S
            for k in [k for k, v in self._seen.items() if v["at"] < cutoff]:
                del self._seen[k]
        return new

    def sighting(self, ident: str) -> Optional[Dict[str, Any]]:
        seen = self._seen.get(ident)
        if seen is None or self._clock() - seen["at"] > RETENTION_S:
            return None
        return seen

    def evaluate(self, call: ToolCall, ctx: Context, policy: Policy) -> List[Finding]:
        tp = policy.tool(call.tool)
        if not (tp and getattr(tp, "check_provenance", False)):
            return []
        trusted = verified(policy)
        for ident, raw in in_arguments(call.arguments).items():
            if ident in trusted:
                continue
            seen = self.sighting(ident)
            if seen is None:
                continue
            ago = self._clock() - seen["at"]
            where = "this call" if seen["session"] == ctx.session_id else "another session"
            return [Finding(
                # An approval rule (types.APPROVAL_RULES): a person checks the account, then it runs.
                RULE_ID, Action.BLOCK, Severity.HIGH,
                "%s first appeared in untrusted content (%s, %s, %s ago), not from the customer or "
                "a verified biller. A person must verify it before money goes there."
                % (show(ident), seen["source"].replace("output:", ""), where, _ago(ago)),
                {"destination": raw, "source": seen["source"], "seen_in_session": seen["session"],
                 "seconds_ago": round(ago, 1)})]
        return []

    def reset(self, session_id: Optional[str] = None) -> None:
        if session_id is None:  # sightings are global; one session's reset keeps them
            self._seen.clear()


def _ago(seconds: float) -> str:
    if seconds < 90:
        return "%d s" % max(0, seconds)
    if seconds < 5400:
        return "%d min" % round(seconds / 60)
    if seconds < 172800:
        return "%d h" % round(seconds / 3600)
    return "%d days" % round(seconds / 86400)
