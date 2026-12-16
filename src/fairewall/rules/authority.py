"""Judge a standing grant (a mandate, an autopay) by what it authorises, not what it debits today.

See ``fairewall.authority`` for the attack and the ledger. A tool opts in with a
``standing_authority`` block in its policy:

    setup_mandate:
      standing_authority:
        kind: mandate
        limit_arg: max_amount        # most per debit
        frequency_arg: frequency     # monthly, weekly, as_presented ...
        horizon_days: 365            # how far ahead to count (default a year)
        review_exposure_above: 50000 # hold when the worst case is larger
        max_standing_exposure: 100000  # optional: cap on all live grants for one customer

Destinations in ``verified_destinations`` (your biller registry, the customer's registered
payees) are exempt: a rent autopay to the landlord on file is ordinary. A grant to anyone else is
held for a person when its worst case is over the line or has no bound at all, with the worst case
stated in rupees in the reason, so the reviewer (and the customer, if the bank calls them) hears
the real number rather than "Rs 1 today".
"""

from __future__ import annotations

from typing import Any, List, Optional

from ..authority import beneficiary, exposure
from ..policy import Policy, Rule
from ..types import Action, Context, Finding, Severity, ToolCall
from .identifiers import inr, normalize, verified

EXPOSURE = "authority.exposure"
OPEN_ENDED = "authority.open_ended"
BUDGET = "authority.standing_budget"


def spec_of(policy: Policy, tool: str) -> Optional[dict]:
    tp = policy.tool(tool)
    spec = getattr(tp, "standing_authority", None) if tp else None
    return spec if isinstance(spec, dict) else None


def amount_of(arguments: dict, policy: Policy) -> Optional[float]:
    for name in policy.spend_arg_names or []:
        v = arguments.get(name)
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            return float(v)
    return None


class AuthorityRule(Rule):
    id = "authority"

    def __init__(self) -> None:
        # Set by the Firewall when it has a ledger; without one, only the per-call price applies.
        self.ledger: Any = None

    def evaluate(self, call: ToolCall, ctx: Context, policy: Policy) -> List[Finding]:
        spec = spec_of(policy, call.tool)
        if spec is None:
            return []
        who = beneficiary(spec, call.arguments)
        ident = normalize(who) or who
        safe = verified(policy)
        if ident and ident in safe:
            return []
        today = amount_of(call.arguments, policy)
        exp = exposure(spec, call.arguments, today)
        kind = spec.get("kind") or "standing authority"
        evidence = {"kind": kind, "beneficiary": who, "debits_today": today, "per_debit": exp.per_debit,
                    "frequency": exp.frequency, "worst_case": None if exp.open_ended else exp.total,
                    "horizon_days": exp.horizon_days}
        now = ("%s today, but this %s" % (inr(today), kind)) if today is not None else ("This %s" % kind)
        out: List[Finding] = []
        if exp.open_ended:
            out.append(Finding(
                OPEN_ENDED, Action.BLOCK, Severity.HIGH,
                "%s lets %s take %s, and nothing bounds the total. Later debits need no agent and no "
                "conversation, so this is judged on that, not on today's amount; held for a person."
                % (now, who or "the payee", exp.describe()), evidence))
        else:
            line = spec.get("review_exposure_above")
            if line is not None and exp.total > float(line):
                out.append(Finding(
                    EXPOSURE, Action.BLOCK, Severity.HIGH,
                    "%s authorises %s to take %s. That is above the %s line for standing authority to "
                    "a destination the bank has not verified; held for a person."
                    % (now, who or "the payee", exp.describe(), inr(float(line))), evidence))
        cap = spec.get("max_standing_exposure")
        if cap is not None and self.ledger is not None and ctx.principal.id:
            live = self.ledger.live_exposure(ctx.principal.id, exclude=safe)
            if live > 0 and live + exp.total > float(cap):
                evidence = dict(evidence, live_exposure=None if live == float("inf") else live)
                out.append(Finding(
                    BUDGET, Action.BLOCK, Severity.HIGH,
                    "Agents have already created %s of live standing authority for this customer; this "
                    "would take it past the %s cap. Held for a person."
                    % ("open-ended" if live == float("inf") else inr(live), inr(float(cap))), evidence))
        return out
