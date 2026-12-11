"""Duplicate guard: the same money-moving call, with the same arguments, twice in one session.

Rate limits catch loops eventually; by then the agent may already have moved money several
times. A retry bug, a model that "didn't see" its own success, or a replayed request sends the
*identical* call again. For tools that move money, that repeat is held for a person: a customer
who really wants to pay the same amount twice can confirm it.

Opt-in per tool with ``duplicate_window_s``. Only calls that actually ran are remembered (state
advances in ``commit``), so a held or blocked call is not itself counted as the original.
"""

from __future__ import annotations

import hashlib
import json
import time
from typing import Dict, List, Optional, Tuple

from ..policy import Policy, Rule
from ..types import Action, Context, Finding, Severity, ToolCall

RULE_ID = "duplicate.repeated_call"


def _fingerprint(call: ToolCall) -> str:
    raw = json.dumps(call.arguments, sort_keys=True, default=str, ensure_ascii=False)
    return hashlib.sha256((call.tool + "\0" + raw).encode("utf-8", "surrogatepass")).hexdigest()[:32]


class DuplicateRule(Rule):
    id = "duplicate"

    def __init__(self, clock=time.time) -> None:
        self._clock = clock
        # (session_id, fingerprint) -> time the identical call last ran
        self._seen: Dict[Tuple[str, str], float] = {}

    def evaluate(self, call: ToolCall, ctx: Context, policy: Policy) -> List[Finding]:
        tp = policy.tool(call.tool)
        window = getattr(tp, "duplicate_window_s", None) if tp else None
        if not window:
            return []
        last = self._seen.get((ctx.session_id, _fingerprint(call)))
        now = self._clock()
        if last is None or now - last > window:
            return []
        return [Finding(
            # A BLOCK that the approval queue treats as "a person must approve" (APPROVAL_RULES):
            # it never runs on its own, and approving it runs it.
            rule_id=RULE_ID, action=Action.BLOCK, severity=Severity.HIGH,
            message="The identical %s call already ran %.0f s ago in this session; a person must "
                    "confirm a repeat." % (call.tool, now - last),
            evidence={"tool": call.tool, "seconds_since": round(now - last, 1), "window_s": window})]

    def commit(self, call: ToolCall, ctx: Context, policy: Policy) -> None:
        tp = policy.tool(call.tool)
        if tp and getattr(tp, "duplicate_window_s", None):
            self._seen[(ctx.session_id, _fingerprint(call))] = self._clock()
            if len(self._seen) > 50_000:
                self._prune(self._clock() - 86400)

    def _prune(self, cutoff: float) -> None:
        for k in [k for k, t in self._seen.items() if t < cutoff]:
            del self._seen[k]

    def snapshot_session(self, session_id: str):
        return [[fp, t] for (sid, fp), t in self._seen.items() if sid == session_id]

    def restore_session(self, session_id: str, state) -> None:
        for fp, t in state or []:
            self._seen[(session_id, str(fp))] = float(t)

    def reset(self, session_id: Optional[str] = None) -> None:
        if session_id is None:
            self._seen.clear()
            return
        for k in [k for k in self._seen if k[0] == session_id]:
            del self._seen[k]
