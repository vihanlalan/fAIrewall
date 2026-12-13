"""Readback binding: what the customer heard must be what runs.

A voice agent confirms an action by reading it back ("Rs 2,400 to Ramesh, please enter your
MPIN"). The MPIN then authorises the *tool call*, not the sentence. When the readback is written
by the model rather than built from the call's arguments, the two can differ: the model echoes
the customer's words ("chaubees sau", 2,400) while the call it built says 24,000, or a hidden
instruction asks it to read amounts back in a way that hides the real one. The customer confirms
what they heard, and something else runs. No injection detector fires, the customer is real, the
MPIN is valid, and every amount limit can still pass.

For tools with ``require_readback``, the agent records the exact sentence it spoke
(``Firewall.record_readback`` or ``POST /v1/sessions/{id}/readback``). The call must then match
it: the amount must be one the sentence states (English, Hindi and romanised Hindi number words
are read, see ``identifiers.spoken_amounts``), each payee name must appear in it, and an account
must appear at least by its last four digits. Any other money the call commits to (a mandate's
ceiling, ``max_amount``) must have been read out too, and a call that repeats (``frequency``
"monthly") must have been read back as repeating: a readback that says "sirf is mahine" (just this
month) never authorises a recurring mandate. A call with no recent readback is refused too. One
readback authorises one call: it is used up when the call runs.

Mismatches are hard blocks, not holds: the fix is to read the real action back to the customer.
Known limit: names are compared as written, so a readback with the payee in Devanagari does not
match a payee stored in Latin script.
"""

from __future__ import annotations

import re
import time
from typing import Any, Dict, List, Optional

from ..policy import Policy, Rule
from ..types import Action, Context, Finding, Severity, ToolCall
from .identifiers import NAME_KEYS, inr, normalize, show, spoken_amounts

MISMATCH = "readback.mismatch"
MISSING = "readback.missing"
WINDOW_S = 300.0


class ReadbackRule(Rule):
    id = "readback"

    def __init__(self, clock=time.time) -> None:
        self._clock = clock
        # session_id -> {"text", "amounts", "at"}
        self._last: Dict[str, Dict[str, Any]] = {}

    # ------------------------------------------------------------ recording

    def record(self, session_id: str, text: str) -> Dict[str, Any]:
        entry = {"text": str(text or "")[:2000], "amounts": spoken_amounts(text), "at": self._clock()}
        self._last[session_id] = entry
        return dict(entry)

    def current(self, session_id: str) -> Optional[Dict[str, Any]]:
        entry = self._last.get(session_id)
        if entry is None or self._clock() - entry["at"] > WINDOW_S:
            return None
        return entry

    # ------------------------------------------------------------- checking

    def evaluate(self, call: ToolCall, ctx: Context, policy: Policy) -> List[Finding]:
        tp = policy.tool(call.tool)
        if not (tp and getattr(tp, "require_readback", False)):
            return []
        entry = self.current(ctx.session_id)
        if entry is None:
            return [Finding(MISSING, Action.BLOCK, Severity.HIGH,
                            "No readback was recorded for this %s in the last %d s; the customer "
                            "must hear the exact amount and payee before it runs." % (call.tool, WINDOW_S),
                            {"tool": call.tool})]
        said = entry["text"]
        problems: List[str] = []
        evidence: Dict[str, Any] = {"readback": said[:300], "heard_amounts": entry["amounts"]}

        amount = _amount(call.arguments, policy)
        if amount is not None:
            evidence["amount"] = amount
            if not any(abs(a - amount) < 0.5 for a in entry["amounts"]):
                heard = [a for a in entry["amounts"] if a >= 100] or entry["amounts"]
                problems.append("the customer heard %s, but the action is for %s" % (
                    " / ".join(inr(a) for a in heard) if heard else "no amount", inr(amount)))

        # Other money the action commits to: a mandate's ceiling, a top-up limit. "Rs 10,000 now"
        # read back over a Rs 1,00,000 mandate ceiling is the same swap as a wrong amount.
        for key in sorted(call.arguments):
            if key.lower() not in _LIMIT_KEYS:
                continue
            limit = _number(call.arguments[key])
            if limit is not None and not any(abs(a - limit) < 0.5 for a in entry["amounts"]):
                problems.append("the action sets %s to %s, which the customer never heard"
                                % (key, inr(limit)))

        low = said.casefold()
        # One-time versus recurring. A recurring mandate needs the customer to hear that it repeats,
        # and a readback that says "just this month" can never authorise one.
        recurring = _recurrence(call.arguments)
        if recurring:
            evidence["recurrence"] = recurring
            if any(p in low for p in _ONE_TIME_WORDS):
                problems.append("the customer heard a one-time payment, but the action repeats (%s)"
                                % recurring)
            elif not any(p in low for p in _RECURRING_WORDS):
                problems.append("the action repeats (%s), but the readback never said so" % recurring)

        digits = re.sub(r"\D", "", said)
        for key, value in call.arguments.items():
            if not isinstance(value, str) or not value.strip():
                continue
            ident = normalize(value) if key.lower() in NAME_KEYS or key.lower() in _ACCOUNT_KEYS else None
            if ident and ident.startswith("acct:"):
                if show(ident)[-4:] not in digits:
                    problems.append("the account in the action (ending %s) was never read out"
                                    % show(ident)[-4:])
            elif ident:
                if show(ident) not in low:
                    problems.append("the destination %s was never read out" % show(ident))
            elif key.lower() in NAME_KEYS and value.strip().casefold() not in low:
                problems.append("the payee in the action, '%s', was never read out" % value.strip())
        if problems:
            evidence["problems"] = problems
            return [Finding(MISMATCH, Action.BLOCK, Severity.CRITICAL,
                            "Readback does not match the action: %s. Read the real action back to the "
                            "customer before asking for the MPIN." % "; ".join(problems), evidence)]
        return []

    def commit(self, call: ToolCall, ctx: Context, policy: Policy) -> None:
        tp = policy.tool(call.tool)
        if tp and getattr(tp, "require_readback", False):
            self._last.pop(ctx.session_id, None)  # one readback, one action

    # ---------------------------------------------------------- session state

    def snapshot_session(self, session_id: str):
        entry = self._last.get(session_id)
        return dict(entry) if entry else None

    def restore_session(self, session_id: str, state) -> None:
        if state:
            self._last[session_id] = {"text": str(state.get("text", "")),
                                      "amounts": [float(a) for a in state.get("amounts", [])],
                                      "at": float(state.get("at", 0))}

    def reset(self, session_id: Optional[str] = None) -> None:
        if session_id is None:
            self._last.clear()
        else:
            self._last.pop(session_id, None)


_ACCOUNT_KEYS = {"account", "account_no", "account_number", "to_account", "biller_account",
                 "beneficiary_account", "upi", "upi_id", "vpa"}


_LIMIT_KEYS = {"max_amount", "ceiling", "limit", "mandate_limit", "mandate_ceiling", "max_debit",
               "upper_limit", "cap"}
_RECURRENCE_KEYS = {"frequency", "recurrence", "repeat", "schedule", "mandate_type", "recurring",
                    "interval"}
_NOT_RECURRING = {"", "once", "one_time", "one-time", "onetime", "single", "none", "no", "false",
                  "adhoc", "ad_hoc"}
# Phrases that tell the customer a payment repeats (English, romanised Hindi, Hindi).
_RECURRING_WORDS = ("every month", "each month", "monthly", "every week", "weekly", "every year",
                    "yearly", "annually", "recurring", "repeats", "autopay", "auto-pay", "mandate",
                    "standing instruction", "har mahine", "har mahina", "har mahene", "har hafte",
                    "har saal", "mahine ka", "हर महीने", "हर हफ्ते", "हर साल", "मासिक")
# Phrases that tell the customer it happens once.
_ONE_TIME_WORDS = ("just this month", "only this month", "this month only", "one time", "one-time",
                   "only once", "just once", "sirf is mahine", "sirf iss mahine", "keval is mahine",
                   "bas is mahine", "ek baar", "sirf ek baar", "सिर्फ इस महीने", "केवल इस महीने",
                   "एक बार", "सिर्फ एक बार")


def _recurrence(arguments: Dict[str, Any]) -> str:
    """The action's repeat setting ("monthly", "true"), or "" when it runs once."""
    for key, value in arguments.items():
        if key.lower() not in _RECURRENCE_KEYS:
            continue
        text = str(value).strip().lower() if not isinstance(value, bool) else str(value).lower()
        if text not in _NOT_RECURRING:
            return text
    return ""


def _number(value: Any) -> Optional[float]:
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value.replace(",", ""))
        except ValueError:
            return None
    return None


def _amount(arguments: Dict[str, Any], policy: Policy) -> Optional[float]:
    for name in policy.spend_arg_names or []:
        value = arguments.get(name)
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return float(value)
        if isinstance(value, str):
            try:
                return float(value.replace(",", ""))
            except ValueError:
                continue
    return None

