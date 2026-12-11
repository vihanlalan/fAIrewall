"""An identical money-moving call repeated in one session is held for a person, not run again."""
from fairewall.approvals import ApprovalQueue, ApprovalRequest, needs_human
from fairewall.firewall import Firewall
from fairewall.policy import Policy
from fairewall.types import Principal


def policy(window=600):
    return Policy.from_dict({"max_spend_per_transaction": 1e9, "max_spend_per_session": 1e9, "tools": {
        "redeem": {"allowed_args": ["folio", "amount"], "duplicate_window_s": window},
        "lookup": {"allowed_args": ["folio"]},
    }})


def ctx(fw, sid="s1"):
    return fw.session(sid, Principal("agent-1"))


def test_the_identical_call_is_held_after_it_ran():
    fw = Firewall(policy())
    c = ctx(fw)
    ran = []
    assert fw.execute("redeem", lambda **kw: ran.append(kw) or "ok", {"folio": "77", "amount": 20000}, ctx=c) == "ok"
    again = fw.inspect("redeem", {"folio": "77", "amount": 20000}, ctx=c)
    assert again.verdict == "human" and needs_human(again)
    assert [f.rule_id for f in again.findings if f.action.value == "block"] == ["duplicate.repeated_call"]
    # The raw execute path does not run a held call.
    out = fw.execute("redeem", lambda **kw: ran.append(kw) or "ok", {"folio": "77", "amount": 20000}, ctx=c)
    assert len(ran) == 1 and "duplicate.repeated_call" in str(out)


def test_different_arguments_other_sessions_and_other_tools_are_not_held():
    fw = Firewall(policy())
    c = ctx(fw)
    fw.execute("redeem", lambda **kw: "ok", {"folio": "77", "amount": 20000}, ctx=c)
    assert fw.inspect("redeem", {"folio": "77", "amount": 15000}, ctx=c).verdict == "approve"
    assert fw.inspect("redeem", {"folio": "77", "amount": 20000}, ctx=ctx(fw, "s2")).verdict == "approve"
    fw.execute("lookup", lambda **kw: "ok", {"folio": "77"}, ctx=c)
    assert fw.inspect("lookup", {"folio": "77"}, ctx=c).verdict == "approve"  # not opted in


def test_a_held_call_is_not_remembered_as_the_original():
    fw = Firewall(policy())
    c = ctx(fw)
    d = fw.inspect("redeem", {"folio": "77", "amount": 20000}, ctx=c)  # inspected, never ran
    assert d.verdict == "approve"
    assert fw.inspect("redeem", {"folio": "77", "amount": 20000}, ctx=c).verdict == "approve"


def test_the_window_expires():
    now = [1000.0]
    fw = Firewall(policy(window=60))
    rule = next(r for r in fw.rules if r.id == "duplicate")
    rule._clock = lambda: now[0]
    c = ctx(fw)
    fw.execute("redeem", lambda **kw: "ok", {"folio": "77", "amount": 1}, ctx=c)
    assert fw.inspect("redeem", {"folio": "77", "amount": 1}, ctx=c).verdict == "human"
    now[0] += 61
    assert fw.inspect("redeem", {"folio": "77", "amount": 1}, ctx=c).verdict == "approve"


def test_a_person_can_approve_the_repeat():
    fw = Firewall(policy())
    q = ApprovalQueue(fw)
    ran = []
    c = ctx(fw)
    first = q.run("redeem", lambda **kw: ran.append(kw) or "ok", {"folio": "77", "amount": 20000}, ctx=c)
    assert first == "ok"
    held = q.run("redeem", lambda **kw: ran.append(kw) or "ok", {"folio": "77", "amount": 20000}, ctx=c)
    assert isinstance(held, ApprovalRequest) and len(ran) == 1
    q.approve(held.id, reviewer="customer-service-lead")
    assert len(ran) == 2


def test_the_setting_round_trips_and_leaves_other_policies_unchanged():
    p = policy(window=300)
    assert Policy.from_dict(p.to_dict()).tool("redeem").duplicate_window_s == 300
    assert "duplicate_window_s" not in p.to_dict()["tools"]["lookup"]
