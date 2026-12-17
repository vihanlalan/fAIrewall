"""One receipt per action: everything that led to it, in one file anyone can check.

When a customer disputes a transaction the agent made ("I never agreed to that"), the bank has to
show what the customer was told, what they confirmed, what ran, and under which rules. The audit
log already holds all of it, as separate records in a hash chain. A receipt gathers the records
for one action into one file:

  * the disclosures it relied on (``event_recorded``, e.g. the Key Fact Statement, with the hash of
    the text the platform played), named by the policy decision that checked them;
  * the readback the customer heard before entering their MPIN (``readback_recorded``: an excerpt,
    the full text's SHA-256, and any audio or transcript hashes the voice platform supplied);
  * the decision: verdict, every rule that fired, the policy version and its fingerprint, the
    agent version (``tool_call_inspected``);
  * a person's approval, if one was needed (``approval_*``);
  * that it ran (``tool_call_executed`` or ``tool_call_committed``), with the bank's reference, and
    any standing authority it created (``authority_granted``).

``verify_receipt`` re-hashes every record, so an edited receipt fails. When the audit log is
anchored (fairewall.anchor), each record also carries a Merkle proof to a commitment published
outside the bank's control, so the receipt can be checked without trusting the bank's database or
fAIrewall.

What a receipt proves: these records existed, unchanged, as written by the gateway at the time
(and, once anchored, no later than the anchor). It does not prove what the customer understood,
and a record is only as true as what the integration reported to the gateway.
"""

from __future__ import annotations

import datetime as _dt
from typing import Any, Dict, List, Optional, Sequence

from .audit import record_hash

VERSION = 1
_RAN = ("tool_call_executed", "tool_call_committed")


def _when(ts: Any) -> str:
    try:
        return _dt.datetime.fromtimestamp(float(ts)).strftime("%Y-%m-%d %H:%M:%S")
    except (TypeError, ValueError, OverflowError, OSError):
        return "time not recorded"


def build_receipt(records: Sequence[Dict[str, Any]], call_id: str, *, anchorer: Any = None,
                  log_id: Optional[str] = None) -> Dict[str, Any]:
    """Gather the audit records behind one action (by its ``call_id``) into a receipt."""
    records = list(records)
    idx = next((i for i in range(len(records) - 1, -1, -1)
                if records[i].get("event") == "tool_call_inspected" and records[i].get("call_id") == call_id),
               None)
    if idx is None:
        raise KeyError("No inspected call %r in this audit log." % call_id)
    decision = records[idx]
    session, tool, principal = decision.get("session_id"), decision.get("tool"), decision.get("principal")

    picked: List[Dict[str, Any]] = []
    # Disclosures the decision relied on: named in its conditions.satisfied finding.
    used = {u.get("event_id") for f in decision.get("findings", [])
            for u in (f.get("evidence") or {}).get("satisfied_by", [])}
    picked += [r for r in records[:idx] if r.get("event") == "event_recorded" and r.get("event_id") in used]
    # The readback the customer heard: the last one in this session since the previous action ran.
    for r in reversed(records[:idx]):
        if r.get("session_id") != session:
            continue
        if r.get("event") in _RAN:
            break
        if r.get("event") == "readback_recorded":
            picked.append(r)
            break
    picked.append(decision)
    # After the decision: the approval, whether it ran, and what it created.
    approvals = set()
    ran = None
    for r in records[idx + 1:]:
        ev = r.get("event", "")
        if ev.startswith("approval_") and (r.get("call_id") == call_id or r.get("approval_id") in approvals):
            approvals.add(r.get("approval_id"))
            picked.append(r)
        elif ev == "tool_call_blocked" and r.get("call_id") == call_id:
            picked.append(r)
            break
        elif ran is None and ev in _RAN and r.get("session_id") == session and r.get("tool") == tool and (
                r.get("call_id") in (None, "", call_id)):
            ran = r
            picked.append(r)
        elif ran is not None and ev == "authority_granted" and r.get("session_id") == session:
            picked.append(r)
            break
        elif ran is not None and r.get("event") == "tool_call_inspected" and r.get("session_id") == session:
            break
    picked.sort(key=lambda r: r.get("seq", 0))

    if ran is not None:
        outcome = "executed"
    elif decision.get("verdict") == "human":
        outcome = "held" if not any(r.get("event") == "approval_approved" for r in picked) else "approved, not yet run"
    elif decision.get("action") == "block":
        outcome = "blocked"
    else:
        outcome = "allowed, not run"

    receipt: Dict[str, Any] = {
        "receipt_version": VERSION,
        "call_id": call_id,
        "tool": tool,
        "principal": principal,
        "session_id": session,
        "outcome": outcome,
        "verdict": decision.get("verdict"),
        "policy_version": decision.get("policy_version"),
        "policy_fingerprint": decision.get("policy_fingerprint"),
        "summary": _summary(picked, outcome),
        "records": picked,
        "proofs": {},
    }
    if anchorer is not None and log_id:
        from .anchor import AnchorError
        for r in picked:
            try:
                receipt["proofs"][str(r["seq"])] = anchorer.proof(log_id, int(r["seq"]))
            except AnchorError:
                pass  # newer than the last sealed batch; verify_receipt says so
    return receipt


def _summary(records: List[Dict[str, Any]], outcome: str) -> List[str]:
    out = []
    for r in records:
        ev = r.get("event")
        if ev == "event_recorded":
            data = r.get("data") or {}
            sha = data.get("text_sha256")
            out.append("%s  %s recorded by %s%s" % (_when(r.get("at")), r.get("name"), r.get("source") or "agent",
                                                    " (text sha256 %s...)" % str(sha)[:16] if sha else ""))
        elif ev == "readback_recorded":
            out.append("%s  Customer heard: “%s” (sha256 %s...)%s" % (
                _when(r.get("at")), r.get("excerpt", ""), str(r.get("text_sha256", ""))[:16],
                "; evidence " + ", ".join("%s %s..." % (k, str(v)[:16]) for k, v in r["evidence"].items())
                if r.get("evidence") else ""))
        elif ev == "tool_call_inspected":
            rules = [f["rule_id"] for f in r.get("findings", [])]
            out.append("%s  Decision on %s: %s under policy %s (%s)%s" % (
                _when(r.get("timestamp")), r.get("tool"), r.get("verdict"), r.get("policy_version"),
                r.get("policy_fingerprint"), "; rules: " + ", ".join(rules) if rules else "; no rule objected"))
        elif ev and ev.startswith("approval_"):
            out.append("Approval %s: %s by %s%s" % (r.get("approval_id"), r.get("status"), r.get("decided_by") or "-",
                                                   " (%s)" % r["note"] if r.get("note") else ""))
        elif ev in _RAN:
            ref = r.get("reference")
            out.append("%s  Ran%s" % (_when(r.get("at") or r.get("timestamp")), " (bank reference %s)" % ref if ref else ""))
        elif ev == "authority_granted":
            out.append("Created standing authority %s for %s" % (r.get("grant_id"), r.get("beneficiary")))
        elif ev == "tool_call_blocked":
            out.append("Blocked: it did not run")
    out.append("Outcome: " + outcome)
    return out


def verify_receipt(receipt: Dict[str, Any], backend: Any = None) -> Dict[str, Any]:
    """Re-check a receipt with no database: every record's hash, and each anchor proof it carries."""
    from .anchor import check_proof
    problems: List[str] = []
    anchored = 0
    for r in receipt.get("records", []):
        if record_hash(r) != r.get("hash"):
            problems.append("record %s was changed after it was written" % r.get("seq"))
            continue
        proof = receipt.get("proofs", {}).get(str(r.get("seq")))
        if proof is None:
            continue
        if proof.get("record", {}).get("hash") != r.get("hash"):
            problems.append("the proof for record %s is for a different record" % r.get("seq"))
            continue
        result = check_proof(proof, backend)
        if result.get("valid"):
            anchored += 1
        else:
            problems.append("record %s: %s" % (r.get("seq"), result.get("detail")))
    total = len(receipt.get("records", []))
    return {
        "valid": not problems and total > 0,
        "records": total,
        "anchored": anchored,
        "problems": problems,
        "detail": ("%d records, all unchanged. %s" % (
            total, "None are anchored yet, so this checks each record against its own hash only."
            if anchored == 0 else "All %d are anchored outside the bank." % total if anchored == total
            else "%d are anchored outside the bank; the rest are newer than the last anchor." % anchored))
        if not problems else "; ".join(problems),
    }


__all__ = ["build_receipt", "verify_receipt"]
