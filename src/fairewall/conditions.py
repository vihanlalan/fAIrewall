"""Conditions a bank sets on an action: what must have happened first, and what must not.

Caps and allow-lists look at one call. Many banking rules are about the order of things:

  * **Required steps.** A loan may only be booked after the Key Fact Statement (KFS) was read to the
    customer, for that loan amount, recently. A fee-bearing product only after its fees were stated.
  * **Cooling-off.** For a customer aged 60 or over, a loan above Rs 50,000 only some hours after
    the KFS was read, so a customer being pressured on another phone gets time to think or call
    family.
  * **Sequences.** Money leaving to a destination the bank has not verified within 24 hours of a
    loan disbursal or a mutual-fund redemption: the pattern of a customer being emptied out.

These need two things the per-call rules do not have, and this module adds both:

  1. **An event ledger** per customer: what happened and when. The agent platform records
     disclosures as it plays them (``record_event("kfs_read", {"amount": 300000, ...})``), and
     every tool that ran is recorded automatically as ``tool:<name>``. Events outlive the
     session, so a cooling-off that spans hours, or a check across two calls, works.
  2. **Customer attributes** (age, segment) passed by the integration from the bank's own
     records with each call (``ctx.metadata["customer"]``). They come from the bank's systems,
     never from the model or the conversation.

The rule that reads them is ``fairewall.rules.conditions``. Conditions are declared per tool in
the policy YAML, so the bank's risk and compliance teams own them, version them and roll them out
through the control plane without touching the agent or its model.

What a recorded disclosure proves: that the agent platform says it played the KFS (with the hash
of the text it played, if supplied). It does not prove the customer understood it.
"""

from __future__ import annotations

import json
import threading
import time
import uuid
from typing import Any, Callable, Dict, List, Optional, Sequence

from .db import Database

_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY, ns TEXT NOT NULL DEFAULT '', at REAL NOT NULL,
    principal TEXT NOT NULL DEFAULT '', session TEXT NOT NULL DEFAULT '', name TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT '', data TEXT NOT NULL DEFAULT '{}');
CREATE INDEX IF NOT EXISTS events_by_principal ON events (ns, principal, name, at)
"""


class EventLedger:
    """What happened for each customer, and when. Thread-safe; share one across gateways."""

    def __init__(self, target: Any = ":memory:", *, namespace: str = "",
                 clock: Callable[[], float] = time.time) -> None:
        self.db = Database(target, schema="fairewall_events")
        self.db.create(_SCHEMA)
        self.ns = namespace
        self.clock = clock
        self._lock = threading.RLock()

    def now(self) -> float:
        return float(self.clock())

    def record(self, name: str, *, principal: str, session: str = "", data: Optional[Dict[str, Any]] = None,
               source: str = "agent") -> Dict[str, Any]:
        if not name or not str(name).strip():
            raise ValueError("An event needs a name.")
        if not principal:
            raise ValueError("An event needs the customer it belongs to.")
        eid = "evt_" + uuid.uuid4().hex[:16]
        at = self.now()
        with self.db.transaction() as db:
            db.execute("INSERT INTO events (id, ns, at, principal, session, name, source, data)"
                       " VALUES (?,?,?,?,?,?,?,?)",
                       (eid, self.ns, at, principal[:200], session[:200], str(name)[:100], source[:30],
                        json.dumps(data or {}, default=str)[:4000]))
        return {"id": eid, "at": at, "principal": principal, "session": session, "name": str(name),
                "source": source, "data": dict(data or {})}

    def latest(self, principal: str, names: Sequence[str], *, since: Optional[float] = None,
               limit: int = 50) -> List[Dict[str, Any]]:
        """Events with any of ``names`` for one customer, newest first."""
        names = [n for n in names if n]
        if not principal or not names:
            return []
        sql = ("SELECT * FROM events WHERE ns=? AND principal=? AND name IN (%s)"
               % ",".join("?" * len(names)))
        args: List[Any] = [self.ns, principal, *names]
        if since is not None:
            sql += " AND at>=?"
            args.append(float(since))
        sql += " ORDER BY at DESC LIMIT ?"
        args.append(max(1, int(limit)))
        with self.db.transaction() as db:
            rows = list(db.execute(sql, args))
        return [{"id": r["id"], "at": r["at"], "principal": r["principal"], "session": r["session"],
                 "name": r["name"], "source": r["source"], "data": json.loads(r["data"] or "{}")}
                for r in rows]

    def events(self, principal: str, limit: int = 200) -> List[Dict[str, Any]]:
        with self.db.transaction() as db:
            rows = list(db.execute("SELECT name FROM events WHERE ns=? AND principal=? GROUP BY name",
                                   (self.ns, principal)))
        return self.latest(principal, [r["name"] for r in rows], limit=limit)


__all__ = ["EventLedger"]
