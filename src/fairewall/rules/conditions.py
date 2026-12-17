"""Bank-defined conditions on a tool: required prior steps, cooling-off, and forbidden sequences.

See ``fairewall.conditions`` for the event ledger and why. A tool opts in with a ``conditions``
list in its policy; each entry is one condition:

    book_preapproved_loan:
      conditions:
        - id: kfs_before_loan                # required step
          require_event: kfs_read
          label: the Key Fact Statement
          max_age_hours: 24                  # read within the last day
          match: {amount: amount}            # ...for this loan amount (event field: call argument)
          action: block                      # a person cannot waive it; the agent must read the KFS
        - id: senior_cooling_off             # cooling-off
          when: {customer: {age_at_least: 60}, amount_above: 50000}
          require_event: kfs_read
          label: the Key Fact Statement
          match: {amount: amount}
          min_age_hours: 4                   # at least 4 hours after it was read
          action: block
    pay_upi:
      conditions:
        - id: outflow_after_credit           # forbidden sequence
          when: {destination: unverified}
          forbid_after: [tool:book_preapproved_loan, tool:redeem_mutual_fund]
          within_hours: 24
          action: hold                       # a person calls the customer back, then it may run

``when`` narrows a condition (all parts must hold):
  * ``customer``: attributes from the bank's records, e.g. ``{age_at_least: 60}``,
    ``{segment: [senior, pensioner]}``. Suffixes ``_at_least``, ``_above``, ``_below``,
    ``_at_most`` compare numbers; anything else must equal (or be one of a list). When the
    integration did not send the attribute, the condition applies (fail safe) unless
    ``if_unknown: skip``.
  * ``amount_above``: the call's amount is over this. The amount is the policy's spend argument,
    or ``amount_arg`` on the condition for a call that is not a spend (a loan amount).
  * ``destination: unverified``: the call's destination is not in ``verified_destinations``.
  * ``tainted: true``: the session has read untrusted content.

Rule ids: ``conditions.block`` (no override) and ``conditions.hold`` (a person may approve; it is
in ``APPROVAL_RULES``). The condition's id is in the evidence. When conditions pass, the call
carries an allow-level ``conditions.satisfied`` finding naming the events that satisfied them, so
the audit record (and the action's receipt) shows which disclosure the action relied on.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from ..policy import Policy, Rule
from ..types import Action, Context, Finding, Severity, ToolCall
from .identifiers import inr, normalize, verified

BLOCK = "conditions.block"
HOLD = "conditions.hold"
SATISFIED = "conditions.satisfied"


def conditions_of(policy: Policy, tool: str) -> List[Dict[str, Any]]:
    tp = policy.tool(tool)
    raw = getattr(tp, "conditions", None) if tp else None
    return [c for c in (raw or []) if isinstance(c, dict)]


def _num(v: Any) -> Optional[float]:
    if isinstance(v, bool) or v is None:
        return None
    if isinstance(v, (int, float)):
        return float(v)
    try:
        return float(str(v).replace(",", "").strip())
    except ValueError:
        return None


def _amount(arguments: Dict[str, Any], policy: Policy) -> Optional[float]:
    for name in policy.spend_arg_names or []:
        v = _num(arguments.get(name))
        if v is not None:
            return v
    return None


def _destination(arguments: Dict[str, Any]) -> Tuple[str, Optional[str]]:
    from .identifiers import DEST_KEYS
    for k in sorted(arguments):
        if k.lower() in DEST_KEYS:
            n = normalize(arguments[k])
            if n:
                return str(arguments[k]), n
    for k in sorted(arguments):
        if k.lower() in DEST_KEYS and arguments[k] not in (None, ""):
            return str(arguments[k]), None
    return "", None


def _span(seconds: float) -> str:
    seconds = max(0, int(round(seconds)))
    h, m = divmod(seconds // 60, 60)
    if h and m:
        return "%d h %d min" % (h, m)
    if h:
        return "%d h" % h
    return "%d min" % max(1, m) if seconds >= 60 else "under a minute"


_COMPARE = (("_at_least", lambda a, b: a >= b), ("_at_most", lambda a, b: a <= b),
            ("_above", lambda a, b: a > b), ("_below", lambda a, b: a < b))


def _customer_matches(test: Dict[str, Any], customer: Dict[str, Any]) -> Tuple[bool, List[str]]:
    """(applies, unknown attribute names). Unknown attributes are reported, not guessed."""
    unknown: List[str] = []
    for key, want in test.items():
        for suffix, op in _COMPARE:
            if key.endswith(suffix):
                attr = key[: -len(suffix)]
                have = _num(customer.get(attr))
                if have is None:
                    unknown.append(attr)
                elif not op(have, float(want)):
                    return False, unknown
                break
        else:
            if key not in customer or customer.get(key) in (None, ""):
                unknown.append(key)
                continue
            have = customer[key]
            wanted = want if isinstance(want, (list, tuple, set)) else [want]
            if str(have).lower() not in {str(w).lower() for w in wanted}:
                return False, unknown
    return True, unknown


class ConditionsRule(Rule):
    id = "conditions"

    def __init__(self) -> None:
        # Set by the Firewall when it has an event ledger. Without one, a condition that needs
        # events cannot be satisfied, so it fails closed.
        self.ledger: Any = None

    def evaluate(self, call: ToolCall, ctx: Context, policy: Policy) -> List[Finding]:
        conds = conditions_of(policy, call.tool)
        if not conds:
            return []
        out: List[Finding] = []
        used: List[Dict[str, Any]] = []
        missing = set()  # a disclosure already reported missing is not reported again
        for cond in conds:
            applies, why_applies = self._applies(cond, call, ctx, policy)
            if not applies:
                continue
            finding, events = self._check(cond, call, ctx, policy, why_applies)
            if finding is not None:
                key = finding.evidence.get("require_event") if "ready_at" not in finding.evidence else None
                if key and key in missing:
                    continue
                if key:
                    missing.add(key)
                out.append(finding)
            else:
                used.extend({"condition": cond.get("id", ""), "event_id": e["id"], "event": e["name"],
                             "at": e["at"]} for e in events)
        if not out and used:
            out.append(Finding(SATISFIED, Action.ALLOW, Severity.INFO,
                               "Bank conditions met: " + ", ".join(sorted({u["condition"] for u in used})),
                               {"satisfied_by": used}))
        return out

    # ----------------------------------------------------------------- parts

    def _applies(self, cond: Dict[str, Any], call: ToolCall, ctx: Context,
                 policy: Policy) -> Tuple[bool, List[str]]:
        when = cond.get("when") or {}
        why: List[str] = []
        if "customer" in when:
            customer = ctx.metadata.get("customer") or {}
            ok, unknown = _customer_matches(dict(when["customer"]), dict(customer))
            if not ok:
                return False, why
            if unknown:
                if str(cond.get("if_unknown", "apply")) == "skip":
                    return False, why
                why.append("customer %s not supplied, so the stricter rule applies" % ", ".join(unknown))
            else:
                why.append(", ".join("%s %s" % (k.replace("_", " "), v) for k, v in when["customer"].items()))
        if "amount_above" in when:
            arg = cond.get("amount_arg")
            amount = _num(call.arguments.get(arg)) if arg else _amount(call.arguments, policy)
            if amount is None or amount <= float(when["amount_above"]):
                return False, why
            why.append("amount %s is above %s" % (inr(amount), inr(float(when["amount_above"]))))
        if when.get("destination") == "unverified":
            shown, ident = _destination(call.arguments)
            if ident is not None and ident in verified(policy):
                return False, why
            why.append("%s is not a destination the bank has verified" % (shown or "the destination"))
        if when.get("tainted") and not ctx.tainted:
            return False, why
        return True, why

    def _finding(self, cond: Dict[str, Any], message: str, evidence: Dict[str, Any]) -> Finding:
        hold = str(cond.get("action", "block")).lower() == "hold"
        if cond.get("message"):
            message = "%s (%s)" % (cond["message"], message)
        return Finding(HOLD if hold else BLOCK, Action.BLOCK, Severity.HIGH,
                       message + (" Held for a person." if hold else ""),
                       dict(evidence, condition=cond.get("id", "")))

    def _check(self, cond: Dict[str, Any], call: ToolCall, ctx: Context, policy: Policy,
               why: List[str]) -> Tuple[Optional[Finding], List[Dict[str, Any]]]:
        principal = ctx.principal.id
        context = (" Applies because " + "; ".join(why) + ".") if why else ""
        ledger = self.ledger
        now = ledger.now() if ledger is not None else 0.0

        # Forbidden sequence: none of these may have happened in the window.
        after = cond.get("forbid_after")
        if after:
            names = [after] if isinstance(after, str) else list(after)
            hours = float(cond.get("within_hours", 24))
            if ledger is None:
                return self._finding(cond, "No event ledger is configured, so fAIrewall cannot tell whether %s "
                                     "happened recently; failing closed.%s" % (" or ".join(names), context),
                                     {"forbid_after": names}), []
            recent = ledger.latest(principal, names, since=now - hours * 3600, limit=1)
            if recent:
                e = recent[0]
                what = e["name"][5:] if e["name"].startswith("tool:") else e["name"]
                amount = next((_num(v) for k, v in sorted((e["data"] or {}).items())
                               if "amount" in k and _num(v) is not None), None)
                return self._finding(cond, "%s%s ran %s ago for this customer. Within %s hours of it, this "
                                     "action is not allowed to run on its own.%s"
                                     % (what, " (%s)" % inr(amount) if amount is not None else "",
                                        _span(now - e["at"]), _hours(hours), context),
                                     {"after_event": e["id"], "after": e["name"], "event_at": e["at"]}), []

        # Required step, optionally with a cooling-off.
        name = cond.get("require_event")
        if not name:
            return None, []
        label = str(cond.get("label") or name)
        if ledger is None:
            return self._finding(cond, "No event ledger is configured, so fAIrewall cannot confirm %s "
                                 "happened; failing closed." % label, {"require_event": name}), []
        max_age = cond.get("max_age_hours")
        since = now - float(max_age) * 3600 if max_age is not None else None
        found = ledger.latest(principal, [name], since=since)
        if not found:
            return self._finding(cond, "%s has not been recorded for this customer%s. It must come first.%s"
                                 % (_cap(label), " in the last %s hours" % _hours(float(max_age))
                                    if max_age is not None else "", context),
                                 {"require_event": name, "max_age_hours": max_age}), []
        match = cond.get("match") or {}
        fitting = [e for e in found if _fits(e, match, call.arguments)]
        if not fitting:
            e = found[0]
            diffs = ", ".join("%s %s, this call %s" % (field, _show((e["data"] or {}).get(field)),
                                                       _show(call.arguments.get(arg)))
                              for field, arg in match.items())
            return self._finding(cond, "The latest %s on record does not match this call (%s). It must be "
                                 "given again for what is being done now.%s" % (_bare(label), diffs, context),
                                 {"require_event": name, "event_id": e["id"]}), []
        e = fitting[0]
        min_age = cond.get("min_age_hours")
        if min_age is not None:
            ready = e["at"] + float(min_age) * 3600
            if now < ready:
                return self._finding(cond, "%s was given %s ago. Cooling-off: this can run %s after it, "
                                     "%s from now.%s"
                                     % (_cap(label), _span(now - e["at"]), _hours_text(float(min_age)),
                                        _span(ready - now), context),
                                     {"require_event": name, "event_id": e["id"], "event_at": e["at"],
                                      "ready_at": ready}), []
        return None, [e]


def _fits(event: Dict[str, Any], match: Dict[str, str], arguments: Dict[str, Any]) -> bool:
    data = event.get("data") or {}
    for field, arg in match.items():
        a, b = data.get(field), arguments.get(arg)
        na, nb = _num(a), _num(b)
        if na is not None and nb is not None:
            if abs(na - nb) > 0.005:
                return False
        elif str(a).strip().lower() != str(b).strip().lower():
            return False
    return True


def _show(v: Any) -> str:
    n = _num(v)
    return inr(n) if n is not None else ("none" if v in (None, "") else str(v))


def _hours(h: float) -> str:
    return ("%d" % h) if float(h).is_integer() else ("%g" % h)


def _hours_text(h: float) -> str:
    return "%s hour%s" % (_hours(h), "" if h == 1 else "s")


def _bare(label: str) -> str:
    return label[4:] if label.lower().startswith("the ") else label


def _cap(s: str) -> str:
    return s[:1].upper() + s[1:]
