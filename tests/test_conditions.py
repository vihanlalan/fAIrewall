"""Bank conditions (required steps, cooling-off, sequences), action receipts, and recall by payee."""

import pytest

from fairewall import Firewall
from fairewall.approvals import ApprovalQueue, needs_human
from fairewall.authority import AuthorityLedger
from fairewall.conditions import EventLedger
from fairewall.policy import Policy
from fairewall.receipt import build_receipt, verify_receipt
from fairewall.types import Context, Principal

H = 3600.0
SAFE = "safe.custody.desk@demopay"
LANDLORD = "rajesh.sharma@demobank"

KFS = {"id": "kfs", "require_event": "kfs_read", "label": "the Key Fact Statement", "max_age_hours": 24,
       "match": {"loan_amount": "loan_amount"}}
SENIOR = {"id": "senior", "when": {"customer": {"age_at_least": 60}, "amount_above": 50000},
          "amount_arg": "loan_amount", "require_event": "kfs_read", "label": "the Key Fact Statement",
          "match": {"loan_amount": "loan_amount"}, "min_age_hours": 4}
OUTFLOW = {"id": "outflow", "when": {"destination": "unverified"}, "forbid_after": ["tool:book_loan"],
           "within_hours": 24, "action": "hold"}


def _policy(**tools):
    base = {"book_loan": {"allowed_args": ["loan_amount"], "conditions": [KFS, SENIOR]},
            "pay_upi": {"allowed_args": ["vpa", "amount"], "conditions": [OUTFLOW]}}
    base.update(tools)
    return Policy.from_dict({"default_deny": True, "spend_arg_names": ["amount"], "max_spend_per_transaction": 1e6,
                             "max_spend_per_session": 1e7, "verified_destinations": [LANDLORD], "tools": base})


@pytest.fixture
def clock():
    return [1_800_000_000.0]


@pytest.fixture
def fw(clock):
    return Firewall(_policy(), events=EventLedger(":memory:", clock=lambda: clock[0]))


def _ctx(fw, customer="C1", **attrs):
    ctx = fw.session("s-" + customer, Principal(customer))
    ctx.metadata["customer"] = attrs
    return ctx


def _ids(d):
    return [f.rule_id for f in d.findings]


# ------------------------------------------------------------------ required steps and cooling-off

def test_loan_needs_the_kfs_first_for_that_amount(fw):
    ctx = _ctx(fw, age=40)
    d = fw.inspect("book_loan", {"loan_amount": 300000}, ctx=ctx)
    assert d.verdict == "block" and _ids(d) == ["conditions.block"]          # one finding, not two
    assert "has not been recorded" in d.reason
    fw.record_event("C1", "kfs_read", {"loan_amount": 200000})
    d = fw.inspect("book_loan", {"loan_amount": 300000}, ctx=ctx)
    assert "does not match" in d.reason and "Rs 2,00,000" in d.reason and "Rs 3,00,000" in d.reason
    fw.record_event("C1", "kfs_read", {"loan_amount": 300000})
    d = fw.inspect("book_loan", {"loan_amount": 300000}, ctx=ctx)
    assert d.verdict == "approve" and d.reason == "Allowed."
    assert d.findings[0].rule_id == "conditions.satisfied"
    assert {u["condition"] for u in d.findings[0].evidence["satisfied_by"]} == {"kfs"}


def test_kfs_goes_stale(fw, clock):
    ctx = _ctx(fw, age=40)
    fw.record_event("C1", "kfs_read", {"loan_amount": 300000})
    clock[0] += 25 * H
    assert "in the last 24 hours" in fw.inspect("book_loan", {"loan_amount": 300000}, ctx=ctx).reason


def test_senior_cooling_off_counts_from_the_kfs(fw, clock):
    ctx = _ctx(fw, age=67)
    fw.record_event("C1", "kfs_read", {"loan_amount": 300000})
    clock[0] += 1 * H
    d = fw.inspect("book_loan", {"loan_amount": 300000}, ctx=ctx)
    assert d.verdict == "block" and "Cooling-off" in d.reason and "3 h from now" in d.reason
    assert d.findings[0].evidence["condition"] == "senior"
    clock[0] += 3 * H
    assert fw.inspect("book_loan", {"loan_amount": 300000}, ctx=ctx).verdict == "approve"


def test_cooling_off_only_where_the_bank_said(fw):
    fw.record_event("C1", "kfs_read", {"loan_amount": 300000})
    fw.record_event("C1", "kfs_read", {"loan_amount": 40000})
    assert fw.inspect("book_loan", {"loan_amount": 300000}, ctx=_ctx(fw, age=45)).verdict == "approve"
    assert fw.inspect("book_loan", {"loan_amount": 40000}, ctx=_ctx(fw, age=67)).verdict == "approve"


def test_unknown_customer_attribute_fails_safe_unless_told_to_skip(clock):
    fw = Firewall(_policy(), events=EventLedger(":memory:", clock=lambda: clock[0]))
    fw.record_event("C1", "kfs_read", {"loan_amount": 300000})
    d = fw.inspect("book_loan", {"loan_amount": 300000}, ctx=_ctx(fw))
    assert d.verdict == "block" and "age not supplied" in d.reason
    lenient = dict(SENIOR, if_unknown="skip")
    fw2 = Firewall(_policy(book_loan={"allowed_args": ["loan_amount"], "conditions": [KFS, lenient]}),
                   events=EventLedger(":memory:", clock=lambda: clock[0]))
    fw2.record_event("C1", "kfs_read", {"loan_amount": 300000})
    assert fw2.inspect("book_loan", {"loan_amount": 300000}, ctx=_ctx(fw2)).verdict == "approve"


def test_customer_segment_membership(clock):
    cond = {"id": "seg", "when": {"customer": {"segment": ["senior", "pensioner"]}},
            "require_event": "callback_done"}
    fw = Firewall(_policy(close_fd={"allowed_args": ["fd"], "conditions": [cond]}),
                  events=EventLedger(":memory:", clock=lambda: clock[0]))
    assert fw.inspect("close_fd", {"fd": "1"}, ctx=_ctx(fw, segment="Pensioner")).verdict == "block"
    assert fw.inspect("close_fd", {"fd": "1"}, ctx=_ctx(fw, "C2", segment="retail")).verdict == "approve"


def test_no_ledger_fails_closed():
    fw = Firewall(_policy())
    d = fw.inspect("book_loan", {"loan_amount": 1000}, ctx=_ctx(fw, age=30))
    assert d.verdict == "block" and "No event ledger" in d.reason
    with pytest.raises(ValueError):
        fw.record_event("C1", "kfs_read")


# ------------------------------------------------------------------ sequences

def test_outflow_after_a_loan_is_held_for_a_person(fw, clock):
    ctx = _ctx(fw, age=40)
    assert fw.inspect("pay_upi", {"vpa": SAFE, "amount": 24900}, ctx=ctx).verdict == "approve"
    fw.record_event("C1", "kfs_read", {"loan_amount": 300000})
    fw.execute("book_loan", lambda **a: "LN1", {"loan_amount": 300000}, ctx=ctx)
    d = fw.inspect("pay_upi", {"vpa": SAFE, "amount": 24900}, ctx=ctx)
    assert d.verdict == "human" and needs_human(d) and _ids(d) == ["conditions.hold"]
    assert "book_loan (Rs 3,00,000)" in d.reason
    # A verified destination is not held; another customer is not affected; it expires.
    assert fw.inspect("pay_upi", {"vpa": LANDLORD, "amount": 15000}, ctx=ctx).verdict == "approve"
    assert fw.inspect("pay_upi", {"vpa": SAFE, "amount": 100}, ctx=_ctx(fw, "C2")).verdict == "approve"
    clock[0] += 25 * H
    assert fw.inspect("pay_upi", {"vpa": SAFE, "amount": 24900}, ctx=ctx).verdict == "approve"


def test_blocked_tool_is_not_recorded_as_having_run(fw):
    ctx = _ctx(fw, age=40)
    fw.execute("book_loan", lambda **a: "LN1", {"loan_amount": 300000}, ctx=ctx)   # blocked: no KFS
    assert fw.inspect("pay_upi", {"vpa": SAFE, "amount": 24900}, ctx=ctx).verdict == "approve"


# ------------------------------------------------------------------ policy

@pytest.mark.parametrize("bad, msg", [
    ({"id": "x", "require_event": "e", "max_age_hour": 2}, "unknown keys"),
    ({"require_event": "e"}, "needs an id"),
    ({"id": "x"}, "require_event or forbid_after"),
    ({"id": "x", "require_event": "e", "action": "warn"}, "block or hold"),
    ({"id": "x", "require_event": "e", "when": {"age": 60}}, "'when' may only use"),
    ({"id": "x", "require_event": "e", "when": {"destination": "new"}}, "unverified"),
    ({"id": "x", "require_event": "e", "min_age_hours": -1}, "nonnegative"),
])
def test_a_condition_that_could_never_fire_is_refused(bad, msg):
    with pytest.raises(ValueError, match=msg):
        Policy.from_dict({"tools": {"t": {"conditions": [bad]}}})


def test_conditions_round_trip_and_change_the_fingerprint():
    p = _policy()
    assert Policy.from_dict(p.to_dict()).to_dict() == p.to_dict()
    plain = Policy.from_dict({"default_deny": True, "tools": {"book_loan": {"allowed_args": ["loan_amount"]}}})
    assert "conditions" not in plain.to_dict()["tools"]["book_loan"]
    assert plain.fingerprint() != p.fingerprint()


# ------------------------------------------------------------------ receipts

def test_receipt_shows_the_disclosure_readback_decision_and_execution(fw):
    ctx = _ctx(fw, age=40)
    fw.record_event("C1", "kfs_read", {"loan_amount": 300000, "text_sha256": "ab" * 32}, session_id=ctx.session_id)
    fw.record_readback(ctx.session_id, "Confirming a loan of three lakh rupees.", evidence={"audio_sha256": "cd" * 32})
    fw.execute("book_loan", lambda **a: "LN0001", {"loan_amount": 300000}, ctx=ctx)
    ran = [r for r in fw.audit.records() if r["event"] == "tool_call_executed"][-1]
    receipt = fw.receipt(ran["call_id"])
    events = [r["event"] for r in receipt["records"]]
    assert events == ["event_recorded", "readback_recorded", "tool_call_inspected", "tool_call_executed"]
    assert receipt["outcome"] == "executed"
    text = "\n".join(receipt["summary"])
    assert "kfs_read recorded" in text and "audio_sha256" in text and "LN0001" in text
    assert verify_receipt(receipt)["valid"]
    receipt["records"][0]["data"]["loan_amount"] = 30000          # someone edits the disclosure
    check = verify_receipt(receipt)
    assert not check["valid"] and "changed" in check["detail"]


def test_receipt_for_a_blocked_and_a_held_call(fw):
    ctx = _ctx(fw, age=40)
    fw.execute("book_loan", lambda **a: "LN1", {"loan_amount": 300000}, ctx=ctx)
    blocked = [r for r in fw.audit.records() if r["event"] == "tool_call_blocked"][-1]
    assert fw.receipt(blocked["call_id"])["outcome"] == "blocked"
    fw.record_event("C1", "kfs_read", {"loan_amount": 300000})
    fw.execute("book_loan", lambda **a: "LN1", {"loan_amount": 300000}, ctx=ctx)
    queue = ApprovalQueue(fw)
    d = fw.inspect("pay_upi", {"vpa": SAFE, "amount": 24900}, ctx=ctx)
    req = queue.submit("pay_upi", {"vpa": SAFE, "amount": 24900}, ctx, d)
    assert req.call_id == d.call_id
    queue.reject(req.id, reviewer="ops@bank", note="Customer called back: a scam")
    receipt = fw.receipt(d.call_id)
    assert receipt["outcome"] == "held"
    assert [r["event"] for r in receipt["records"]][-2:] == ["approval_requested", "approval_rejected"]
    assert any("ops@bank" in line for line in receipt["summary"])


def test_receipt_carries_anchor_proofs(tmp_path, fw):
    from fairewall.anchor import Anchorer, FileBackend
    from fairewall.audit import AuditLog
    db = str(tmp_path / "audit.db")
    fw.audit = AuditLog(store=db)
    ctx = _ctx(fw, age=40)
    fw.record_event("C1", "kfs_read", {"loan_amount": 300000})
    fw.execute("book_loan", lambda **a: "LN1", {"loan_amount": 300000}, ctx=ctx)
    anchorer = Anchorer(db, [FileBackend(str(tmp_path / "anchors"))])
    anchorer.run_once()
    call = [r for r in fw.audit.records() if r["event"] == "tool_call_executed"][-1]["call_id"]
    receipt = fw.receipt(call, anchorer=anchorer)
    check = verify_receipt(receipt)
    assert check["valid"] and check["anchored"] == check["records"] == 3
    receipt["proofs"][next(iter(receipt["proofs"]))]["root"] = "00" * 32
    assert not verify_receipt(receipt)["valid"]


def test_unknown_call_has_no_receipt():
    with pytest.raises(KeyError):
        build_receipt([], "nope")


# ------------------------------------------------------------------ recall by payee

def test_recall_by_payee_across_agent_versions():
    from fairewall.authority import Exposure
    ledger = AuthorityLedger(":memory:")
    exp = Exposure(per_debit=2999, debits=12, total=35988, frequency="monthly", horizon_days=365)
    for i, (who, version) in enumerate((("Cashback.Club@demopay", "v3.1"), ("cashback.club@demopay", "v3.2"),
                                        ("gym@demopay", "v3.2"))):
        ledger.record(tool="approve_mandate_request", kind="mandate", arguments={}, exp=exp, beneficiary_=who,
                      principal="C%d" % i, agent_version=version)
    fw = Firewall(Policy(), authority=ledger)
    out = fw.recall(by="fraud-desk", beneficiary="cashback.club@demopay", dry_run=False)
    assert len(out["revoked"]) == 2 and {g["agent_version"] for g in out["revoked"]} == {"v3.1", "v3.2"}
    assert [g["beneficiary"] for g in ledger.grants()] == ["gym@demopay"]


# ------------------------------------------------------------------ gateway

def test_gateway_events_customer_attributes_and_receipts():
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient
    from fairewall.proxy.app import create_app
    from fairewall.state import build_gateway_firewall
    fw = build_gateway_firewall(policy=_policy())
    client = TestClient(create_app(firewall=fw, api_key="agent-key", reviewer_api_key="review-key"))
    agent, reviewer = {"x-api-key": "agent-key"}, {"x-api-key": "review-key"}
    call = {"tool": "book_loan", "arguments": {"loan_amount": 300000}, "session_id": "s1",
            "principal_id": "C9", "customer": {"age": 70}}
    assert client.post("/v1/inspect/tool", json=call, headers=agent).json()["blocked"]
    r = client.post("/v1/events", json={"principal_id": "C9", "name": "kfs_read",
                                        "data": {"loan_amount": 300000}, "session_id": "s1"}, headers=agent)
    assert r.status_code == 200 and r.json()["name"] == "kfs_read"
    d = client.post("/v1/inspect/tool", json=call, headers=agent).json()["decision"]
    assert "Cooling-off" in d["findings"][0]["message"]                     # age 70 came from the payload
    call["customer"] = {"age": 30}
    d = client.post("/v1/inspect/tool", json=call, headers=agent).json()["decision"]
    assert d["verdict"] == "approve"
    client.post("/v1/commit/tool", json={"tool": "book_loan", "arguments": {"loan_amount": 300000},
                                         "session_id": "s1", "reference": "LN77", "call_id": d["call_id"]},
                headers=agent)
    assert client.get("/v1/receipts/" + d["call_id"], headers=agent).status_code == 401
    body = client.get("/v1/receipts/" + d["call_id"], headers=reviewer).json()
    assert body["receipt"]["outcome"] == "executed" and body["verification"]["valid"]
    assert [r["event"] for r in body["receipt"]["records"]][-1] == "tool_call_committed"
    events = client.get("/v1/events", params={"principal": "C9"}, headers=reviewer).json()["events"]
    assert {e["name"] for e in events} == {"kfs_read", "tool:book_loan"}
    assert client.get("/v1/receipts/nope", headers=reviewer).status_code == 404
