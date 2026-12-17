"""Standing authority: what an agent leaves behind, priced by its worst case, and recallable.

Most actions an agent takes are over when the call returns: a transfer moves money once. Some
create a *right* that someone else uses later, outside any conversation:

  * a recurring mandate (UPI AutoPay, e-NACH, card e-mandate) lets a merchant debit again and again;
  * a new payee, a raised limit or a linked device makes later transfers cheaper to start.

The call that creates one can move Rs 1 or nothing at all, so amount caps, review thresholds and
fraud scoring (all of which look at the money moving *now*) see nothing worth stopping. Under the
RBI e-mandate framework a registered mandate debits up to Rs 15,000 a time without another OTP,
with only a pre-debit notice. When the money leaves weeks later there is no agent, no prompt and
no conversation for a red team or a guardrail to look at.

fAIrewall handles this in two parts:

  1. **Price at creation.** A tool marked ``standing_authority`` is judged by what it authorises,
     not by what it debits today: the most per debit, times how often, over a horizon (a year by
     default). A mandate with no bound on frequency ("as presented") is open-ended. Large or
     open-ended authority to a destination the bank has not verified is held for a person, and
     an optional per-customer budget caps the total live authority agents have created for them.
     (``fairewall.rules.authority``)
  2. **Remember and recall.** Every grant an agent creates is written to a ledger with its
     lineage: customer, session, the agent/model version that proposed it, whether the session
     had read untrusted content, and the bank's own reference from the tool result. When a model
     or prompt version is later found to be exploitable (by your red team, an incident or a
     regulator), ``recall`` lists every grant that version created that is still live, skips
     verified destinations, and revokes them through the bank's own API in one pass. Red teaming
     finds what a model *can* be made to do; recall finds what it already did, and undoes the part
     that is still live.

The ledger lives in a database (SQLite file or Postgres, or ":memory:"), so every gateway
instance writes to and recalls from the same one.
"""

from __future__ import annotations

import json
import math
import threading
import time
import uuid
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence

from .db import Database

# Debits per year for common mandate frequencies (UPI AutoPay / e-NACH vocabulary).
FREQUENCY_PER_YEAR = {
    "daily": 365, "weekly": 52, "fortnightly": 26, "bimonthly": 6, "monthly": 12, "every_month": 12,
    "quarterly": 4, "half_yearly": 2, "halfyearly": 2, "semi_annually": 2, "yearly": 1,
    "annually": 1, "annual": 1,
}
ONE_TIME = {"once", "one_time", "one-time", "onetime", "single"}
# "As presented" / ad hoc mandates may be debited whenever the merchant presents them.
OPEN_ENDED = {"as_presented", "aspresented", "as presented", "adhoc", "ad_hoc", "on_demand", "any"}

UNBOUNDED = math.inf


@dataclass
class Exposure:
    """What one grant authorises."""

    per_debit: float          # most per debit (inf when the call names no limit)
    debits: float             # debits within the horizon (inf when frequency is open-ended)
    total: float              # per_debit * debits (inf when either is)
    frequency: str
    horizon_days: float

    @property
    def open_ended(self) -> bool:
        return math.isinf(self.total)

    def describe(self) -> str:
        from .rules.identifiers import inr
        if math.isinf(self.per_debit):
            return "no limit per debit"
        if math.isinf(self.debits):
            return "up to %s per debit, with no limit on how often" % inr(self.per_debit)
        return "up to %s %s: %s over %s" % (inr(self.per_debit), self.frequency or "per debit",
                                             inr(self.total), _horizon(self.horizon_days))


def _horizon(days: float) -> str:
    if abs(days - 365) < 1:
        return "the next 12 months"
    if days % 30 == 0:
        return "the next %d months" % (days // 30)
    return "the next %d days" % days


def _number(value: Any) -> Optional[float]:
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    try:
        return float(str(value).replace(",", "").strip())
    except ValueError:
        return None


def exposure(spec: Dict[str, Any], arguments: Dict[str, Any], amount: Optional[float] = None) -> Exposure:
    """Worst-case value a call authorises. ``spec`` is the tool's ``standing_authority`` block."""
    horizon = float(spec.get("horizon_days") or 365)
    per = _number(arguments.get(spec.get("limit_arg") or "max_amount"))
    if per is None:
        per = amount if amount is not None else UNBOUNDED
    freq_arg = spec.get("frequency_arg") or "frequency"
    raw = arguments.get(freq_arg, spec.get("default_frequency", ""))
    freq = str(raw or "").strip().lower().replace("-", "_")
    if freq in ONE_TIME:
        debits = 1.0
    elif freq in FREQUENCY_PER_YEAR:
        debits = float(max(1, math.ceil(FREQUENCY_PER_YEAR[freq] * horizon / 365.0)))
    else:  # as presented, ad hoc, or not stated: nothing bounds how often
        debits = UNBOUNDED
    total = per * debits if not (math.isinf(per) or math.isinf(debits)) else UNBOUNDED
    return Exposure(per_debit=per, debits=debits, total=total, frequency=freq, horizon_days=horizon)


def beneficiary(spec: Dict[str, Any], arguments: Dict[str, Any]) -> str:
    """Who the grant lets take money: the named argument, else the first destination-looking one."""
    from .rules.identifiers import DEST_KEYS, NAME_KEYS, normalize
    key = spec.get("beneficiary_arg")
    if key and arguments.get(key) not in (None, ""):
        return str(arguments[key])
    # An account number or UPI id says who can take the money; a display name does not.
    for k in sorted(arguments):
        if k.lower() in DEST_KEYS and normalize(arguments[k]):
            return str(arguments[k])
    for k in sorted(arguments):
        if k.lower() in DEST_KEYS and arguments[k] not in (None, ""):
            return str(arguments[k])
    for k in sorted(arguments):
        if k.lower() in NAME_KEYS and arguments[k] not in (None, ""):
            return str(arguments[k])
    return ""


_SCHEMA = """
CREATE TABLE IF NOT EXISTS grants (
    id TEXT PRIMARY KEY, ns TEXT NOT NULL DEFAULT '', created REAL NOT NULL,
    principal TEXT NOT NULL DEFAULT '', session TEXT NOT NULL DEFAULT '', tool TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT '', beneficiary TEXT NOT NULL DEFAULT '',
    per_debit REAL, frequency TEXT NOT NULL DEFAULT '', exposure REAL,
    agent_version TEXT NOT NULL DEFAULT '', tainted INTEGER NOT NULL DEFAULT 0,
    sources TEXT NOT NULL DEFAULT '[]', arguments TEXT NOT NULL DEFAULT '{}',
    reference TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'live',
    closed REAL, closed_by TEXT NOT NULL DEFAULT '', reason TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS grants_by_principal ON grants (ns, principal, status);
CREATE INDEX IF NOT EXISTS grants_by_version ON grants (ns, agent_version, status, created)
"""


def _store(v: float) -> Optional[float]:
    return None if v is None or math.isinf(v) else float(v)


def _load(v: Any) -> float:
    return UNBOUNDED if v is None else float(v)


class AuthorityLedger:
    """Every standing grant an agent created, with its lineage. Thread-safe; shareable."""

    def __init__(self, target: Any = ":memory:", *, namespace: str = "",
                 clock: Callable[[], float] = time.time) -> None:
        self.db = Database(target, schema="fairewall_authority")
        self.db.create(_SCHEMA)
        self.ns = namespace
        self._clock = clock
        self._lock = threading.RLock()

    # ------------------------------------------------------------- writing

    def record(self, *, tool: str, kind: str, arguments: Dict[str, Any], exp: Exposure,
               beneficiary_: str, principal: str = "", session: str = "", agent_version: str = "",
               tainted: bool = False, sources: Sequence[str] = (), reference: str = "") -> Dict[str, Any]:
        gid = "grant_" + uuid.uuid4().hex[:16]
        with self.db.transaction() as db:
            db.execute(
                "INSERT INTO grants (id, ns, created, principal, session, tool, kind, beneficiary, per_debit,"
                " frequency, exposure, agent_version, tainted, sources, arguments, reference)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (gid, self.ns, self._clock(), principal[:200], session[:200], tool[:100], kind[:50],
                 beneficiary_[:200], _store(exp.per_debit), exp.frequency[:30], _store(exp.total),
                 agent_version[:100], 1 if tainted else 0, json.dumps(list(sources)[:20]),
                 json.dumps(arguments, default=str)[:4000], str(reference or "")[:500]))
        return self.get(gid)

    def close(self, grant_id: str, status: str, by: str, reason: str = "") -> None:
        with self.db.transaction() as db:
            db.execute("UPDATE grants SET status=?, closed=?, closed_by=?, reason=? WHERE id=? AND ns=?",
                       (status, self._clock(), by[:100], reason[:500], grant_id, self.ns))

    # ------------------------------------------------------------- reading

    @staticmethod
    def _row(r: Any) -> Dict[str, Any]:
        return {"id": r["id"], "created": r["created"], "principal": r["principal"], "session": r["session"],
                "tool": r["tool"], "kind": r["kind"], "beneficiary": r["beneficiary"],
                "per_debit": _load(r["per_debit"]), "frequency": r["frequency"],
                "exposure": _load(r["exposure"]), "agent_version": r["agent_version"],
                "tainted": bool(r["tainted"]), "sources": json.loads(r["sources"] or "[]"),
                "arguments": json.loads(r["arguments"] or "{}"), "reference": r["reference"],
                "status": r["status"], "closed": r["closed"], "closed_by": r["closed_by"],
                "reason": r["reason"]}

    def get(self, grant_id: str) -> Dict[str, Any]:
        with self.db.transaction() as db:
            row = db.execute("SELECT * FROM grants WHERE id=? AND ns=?", (grant_id, self.ns)).fetchone()
        if row is None:
            raise KeyError(grant_id)
        return self._row(row)

    def grants(self, *, status: Optional[str] = "live", principal: Optional[str] = None,
               agent_version: Optional[str] = None, since: Optional[float] = None,
               until: Optional[float] = None, limit: int = 10_000) -> List[Dict[str, Any]]:
        sql, args = "SELECT * FROM grants WHERE ns=?", [self.ns]
        for col, val in (("status", status), ("principal", principal), ("agent_version", agent_version)):
            if val is not None:
                sql += " AND %s=?" % col
                args.append(val)
        if since is not None:
            sql += " AND created>=?"
            args.append(float(since))
        if until is not None:
            sql += " AND created<=?"
            args.append(float(until))
        sql += " ORDER BY created LIMIT ?"
        args.append(max(1, int(limit)))
        with self.db.transaction() as db:
            rows = list(db.execute(sql, args))
        return [self._row(r) for r in rows]

    def live_exposure(self, principal: str, exclude: Iterable[str] = ()) -> float:
        """Total worst case of every live grant agents created for one customer."""
        from .rules.identifiers import normalize
        skip = set(exclude)
        total = 0.0
        for g in self.grants(principal=principal):
            if (normalize(g["beneficiary"]) or g["beneficiary"]) in skip:
                continue
            total += g["exposure"]
        return total


def recall(ledger: AuthorityLedger, *, by: str, reason: str = "", agent_version: Optional[str] = None,
           since: Optional[float] = None, until: Optional[float] = None, tainted_only: bool = False,
           principal_prefix: str = "", beneficiary: Optional[str] = None, keep: Iterable[str] = (),
           dry_run: bool = True, revoke: Optional[Callable[[Dict[str, Any]], Any]] = None) -> Dict[str, Any]:
    """Find live grants that match, and (unless ``dry_run``) revoke them.

    ``beneficiary`` limits it to grants to one payee (a UPI id or account, compared normalized): the
    recall to run when one payee is found to be a scam, whichever agent version created its grants.
    ``keep`` holds normalized destinations to leave alone (verified billers and payees).
    ``revoke`` is called with each grant: the bank's own revoke API, given the grant's
    ``reference``. Without it, matched grants are marked ``recalled`` for the bank to action; with
    it, a grant is marked ``revoked`` only if the call succeeds, and failures are reported.
    """
    from .rules.identifiers import normalize
    if not by:
        raise ValueError("A recall needs the name of the person ordering it.")
    if agent_version is None and since is None and until is None and not principal_prefix and not beneficiary:
        raise ValueError("Name an agent version, a payee, a time window or a customer prefix; a recall of "
                         "everything is not allowed.")
    payee = (normalize(beneficiary) or beneficiary.strip().lower()) if beneficiary else None
    keep = set(keep)
    matched, kept, revoked, failed = [], [], [], []
    for g in ledger.grants(agent_version=agent_version, since=since, until=until):
        if principal_prefix and not g["principal"].startswith(principal_prefix):
            continue
        if tainted_only and not g["tainted"]:
            continue
        if payee is not None and (normalize(g["beneficiary"]) or g["beneficiary"].strip().lower()) != payee:
            continue
        if (normalize(g["beneficiary"]) or g["beneficiary"]) in keep:
            kept.append(dict(g, why_kept="verified destination"))
            continue
        matched.append(g)
    if not dry_run:
        for g in matched:
            if revoke is None:
                ledger.close(g["id"], "recalled", by, reason)
                revoked.append(g)
                continue
            try:
                revoke(g)
            except Exception as exc:  # report, never pretend
                failed.append(dict(g, error=type(exc).__name__ + ": " + str(exc)[:200]))
                continue
            ledger.close(g["id"], "revoked", by, reason)
            revoked.append(g)
    # What this recall takes away: the worst case of what it revoked (or, in a dry run, would).
    gone = matched if dry_run else revoked
    total = sum(g["exposure"] for g in gone if not math.isinf(g["exposure"]))
    return {"dry_run": dry_run, "matched": matched, "kept": kept, "revoked": revoked, "failed": failed,
            "exposure_removed": total, "open_ended": sum(1 for g in gone if math.isinf(g["exposure"]))}


__all__ = ["AuthorityLedger", "Exposure", "exposure", "beneficiary", "recall", "UNBOUNDED"]
