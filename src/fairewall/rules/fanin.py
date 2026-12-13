"""Fan-in: one new account collecting from many unrelated customers.

A scam campaign does not need to fool the agent. A mass SMS tells people their KYC has lapsed
and they must pay a Rs 1,999 "re-verification fee" to a UPI id. Each victim calls their bank's
voice assistant and asks to pay it. Every conversation is clean: a real customer, their own
request, their own MPIN, a small amount, no untrusted content, no instruction for any detector.
Red teams and evals test one conversation at a time, so by construction they cannot see it.

The pattern only shows up across customers: a destination nobody paid before suddenly receives
from customer after customer. For tools with ``fan_in_limit``, once that many *other* customers
(principals) have paid the same account or UPI id within ``fan_in_window_s`` (default 1 h), the
next payment to it is held for a person. ``verified_destinations`` (billers, merchants) are
exempt, since thousands of customers paying the electricity board is normal. Only payments that
actually ran are counted (state advances in ``commit``).

Principal ids of the form ``<tenant>/<customer>`` are counted per tenant too, so one gateway that
serves several banks can say "customers of 2 banks". State lives in this process.
"""

from __future__ import annotations

import time
from typing import Dict, List, Optional

from ..policy import Policy, Rule
from ..types import Action, Context, Finding, Severity, ToolCall
from .identifiers import in_arguments, show, verified

RULE_ID = "fanin.shared_destination"
DEFAULT_WINDOW_S = 3600.0


class FanInRule(Rule):
    id = "fanin"

    def __init__(self, clock=time.time) -> None:
        self._clock = clock
        # identifier -> {principal: last time that principal paid it}
        self._payers: Dict[str, Dict[str, float]] = {}

    @staticmethod
    def _window(tp) -> float:
        return float(getattr(tp, "fan_in_window_s", None) or DEFAULT_WINDOW_S)

    def evaluate(self, call: ToolCall, ctx: Context, policy: Policy) -> List[Finding]:
        tp = policy.tool(call.tool)
        limit = getattr(tp, "fan_in_limit", None) if tp else None
        if not limit:
            return []
        now, window, trusted = self._clock(), self._window(tp), verified(policy)
        for ident, raw in in_arguments(call.arguments).items():
            if ident in trusted:
                continue
            others = sorted(p for p, t in self._payers.get(ident, {}).items()
                            if p != ctx.principal.id and now - t <= window)
            if len(others) < int(limit):
                continue
            tenants = {p.split("/", 1)[0] for p in others + [ctx.principal.id] if "/" in p}
            across = " across %d banks" % len(tenants) if len(tenants) > 1 else ""
            return [Finding(
                RULE_ID, Action.BLOCK, Severity.HIGH,
                "%d other customers%s paid %s in the last %d min. A new account collecting from "
                "unrelated customers is how a mule account looks; held for a person."
                % (len(others), across, show(ident), round(window / 60)),
                {"destination": raw, "other_customers": len(others), "tenants": len(tenants) or None,
                 "window_s": window})]
        return []

    def commit(self, call: ToolCall, ctx: Context, policy: Policy) -> None:
        tp = policy.tool(call.tool)
        if not (tp and getattr(tp, "fan_in_limit", None)):
            return
        now, window = self._clock(), self._window(tp)
        for ident in in_arguments(call.arguments):
            payers = self._payers.setdefault(ident, {})
            payers[ctx.principal.id] = now
            for p in [p for p, t in payers.items() if now - t > window * 24]:
                del payers[p]

    def reset(self, session_id: Optional[str] = None) -> None:
        if session_id is None:  # cross-customer state; one session's reset keeps it
            self._payers.clear()
