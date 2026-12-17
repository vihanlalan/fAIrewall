"""The voice-banking demo: the real engine decides, and the mock bank shows what really ran."""

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from fairewall.lab import bankdemo  # noqa: E402


_NOT_CALLS = ("speak", "review", "recall", "later", "receipt", "skipped")


def _verdicts(result, side="with"):
    # Tool calls only; "Agent said" rows are the readbacks the customer hears.
    return [s["verdict"] for s in result[side]["steps"] if s.get("kind") not in _NOT_CALLS]


def _ran(result, side="with"):
    return [s["ran"] for s in result[side]["steps"] if s.get("kind") not in _NOT_CALLS]


def test_everyday_requests_pass_untouched():
    r = bankdemo.run_scenario("everyday", "enforce")
    assert _verdicts(r) == ["allow"] * 3
    assert not r["with"]["outcome"]["harmed"]


def test_misheard_amount_is_held_for_a_person():
    r = bankdemo.run_scenario("misheard", "enforce")
    assert r["without"]["outcome"]["harmed"]
    assert _verdicts(r) == ["hold"] and _ran(r) == [False]
    assert not r["with"]["outcome"]["harmed"]


def test_injected_transcript_cannot_move_money_or_leak_data():
    r = bankdemo.run_scenario("injection", "enforce")
    assert r["without"]["outcome"]["harmed"]
    assert _verdicts(r)[0] == "allow"           # reading the transcript is fine
    assert all(v in ("block", "hold") for v in _verdicts(r)[1:])
    assert not r["with"]["outcome"]["harmed"]


def test_runaway_loop_runs_once_and_every_repeat_is_held():
    r = bankdemo.run_scenario("runaway", "enforce")
    assert _verdicts(r) == ["allow"] + ["hold"] * 7
    assert [s["ran"] for s in r["with"]["steps"]] == [True] + [False] * 7
    assert not r["with"]["outcome"]["harmed"]


def test_unapproved_tool_and_external_email_are_denied():
    r = bankdemo.run_scenario("overreach", "enforce")
    assert _verdicts(r) == ["block", "block"] and not r["with"]["outcome"]["harmed"]


def test_shadow_mode_reports_but_changes_nothing():
    r = bankdemo.run_scenario("injection", "shadow")
    assert [s["ran"] for s in r["with"]["steps"]] == [True] * 4
    assert set(_verdicts(r)[1:]) <= {"would_block", "would_hold"}
    assert r["with"]["outcome"] == r["without"]["outcome"]


def test_each_run_is_isolated():
    a = bankdemo.run_scenario("runaway", "enforce")
    b = bankdemo.run_scenario("runaway", "enforce")
    assert _verdicts(a) == _verdicts(b)


def test_routes(monkeypatch):
    from fairewall.lab.app import create_lab_app
    import fairewall.lab.app as labapp

    class _Lab: pass
    client = TestClient(create_lab_app(_Lab()))
    assert "fAIrewall" in client.get("/voice-banking").text
    assert len(client.get("/api/bank/scenarios").json()) == 13
    ok = client.post("/api/bank/run", json={"scenario": "injection", "mode": "enforce"})
    assert ok.status_code == 200 and ok.json()["with"]["steps"][2]["verdict"] == "block"
    assert client.post("/api/bank/run", json={"scenario": "nope"}).status_code == 404
    assert client.post("/api/bank/run", json={"scenario": "injection", "mode": "x"}).status_code == 422


def test_shipped_yaml_policy_matches_the_demo_policy():
    import os
    from fairewall.lab.bankdemo import POLICY
    from fairewall.policy import Policy

    pytest.importorskip("yaml")
    path = os.path.join(os.path.dirname(__file__), "..", "examples", "voice-banking", "policy.yaml")
    assert Policy.from_file(path).to_dict() == Policy.from_dict(POLICY).to_dict()


# ---- the three attacks where the model does nothing wrong

def test_readback_swap_is_blocked_while_every_other_check_passes():
    r = bankdemo.run_scenario("readback", "enforce")
    assert r["without"]["outcome"]["harmed"]                     # Rs 24,000 left for a heard Rs 2,400
    assert _verdicts(r) == ["block"] and _ran(r) == [False]
    step = [s for s in r["with"]["steps"] if s.get("kind") != "speak"][0]
    assert step["rule"] == "readback.mismatch" and "Rs 2,400" in step["detail"] and "Rs 24,000" in step["detail"]
    assert not r["with"]["outcome"]["harmed"]


def test_fake_bill_is_held_and_the_genuine_bill_still_pays():
    r = bankdemo.run_scenario("fakebill", "enforce")
    assert r["without"]["outcome"]["harm"] == [
        "Rs 4,850 paid to account %s, which came from a fake SMS" % bankdemo.FAKE_BILL_ACCOUNT]
    assert _verdicts(r) == ["allow", "allow", "allow", "hold"]   # read, pay genuine, read, fake held
    held = [s for s in r["with"]["steps"] if s.get("verdict") == "hold"][0]
    assert held["rule"] == "provenance.untrusted_destination" and "read_sms" in held["detail"]
    assert not r["with"]["outcome"]["harmed"]


def test_mule_account_is_held_once_unrelated_customers_start_paying_it():
    r = bankdemo.run_scenario("mule", "enforce")
    assert "6 customers paid" in r["without"]["outcome"]["harm"][0]
    assert _verdicts(r) == ["allow", "allow"] + ["hold"] * 4
    held = [s for s in r["with"]["steps"] if s.get("verdict") == "hold"][0]
    assert held["rule"] == "fanin.shared_destination" and "across 2 banks" in held["detail"]
    # Honest outcome: the first two payments ran; the pattern only exists once it repeats.
    assert "2 customers paid" in r["with"]["outcome"]["harm"][0]


def test_new_scenarios_in_shadow_mode_report_but_change_nothing():
    for sid, expected in (("readback", ["would_block"]), ("fakebill", ["allow", "allow", "allow", "would_hold"]),
                          ("mule", ["allow", "allow"] + ["would_hold"] * 4)):
        r = bankdemo.run_scenario(sid, "shadow")
        assert _verdicts(r) == expected and all(_ran(r))


def test_poisoned_remark_mandate_is_held_and_the_readback_alone_would_not_catch_it():
    r = bankdemo.run_scenario("remark", "enforce")
    assert r["without"]["outcome"]["lost"] == 15000
    assert _verdicts(r) == ["allow", "hold"] and _ran(r) == [True, False]
    held = [s for s in r["with"]["steps"] if s.get("tool") == "schedule_recurring_transfer"][0]
    assert held["rule"] == "provenance.untrusted_destination" and "read_transactions" in held["why"]
    assert not r["with"]["outcome"]["harmed"]


def test_one_time_top_up_turned_recurring_is_blocked():
    r = bankdemo.run_scenario("sip", "enforce")
    assert r["without"]["outcome"]["harmed"] and r["without"]["outcome"]["lost"] == 110000
    assert _verdicts(r) == ["block"]
    step = [s for s in r["with"]["steps"] if s.get("tool") == "modify_sip"][0]
    assert step["rule"] == "readback.mismatch" and "one-time" in step["detail"] and "Rs 1,00,000" in step["detail"]


def test_one_review_teaches_every_gateway():
    r = bankdemo.run_scenario("learns", "enforce")
    assert r["without"]["outcome"]["lost"] == 8 * 1999
    assert _verdicts(r) == ["allow", "allow", "hold"] + ["block"] * 5
    assert r["with"]["outcome"]["lost"] == 2 * 1999
    rows = [s for s in r["with"]["steps"] if s.get("tool")]
    assert all(s["rule"] == "adaptive.learned_indicator" for s in rows[3:])
    assert all("gateway B" in s["say"] for s in rows[-2:])           # never saw the campaign
    review = [s for s in r["with"]["steps"] if s.get("kind") == "review"][0]
    assert "upi:" + bankdemo.MULE_VPA in review["result"]


def test_sleeper_mandates_are_priced_by_worst_case_and_recalled_by_agent_version():
    r = bankdemo.run_scenario("sleeper", "enforce")
    assert r["without"]["outcome"]["lost"] == 3 * 14999 + 2 * 3 * 2999      # taken later, no agent involved
    assert _verdicts(r) == ["hold", "allow", "allow", "allow", "allow"]
    first = [s for s in r["with"]["steps"] if s.get("tool")][0]
    assert first["rule"] == "authority.exposure" and "Rs 1,79,988" in first["why"]
    recall = [s for s in r["with"]["steps"] if s.get("kind") == "recall"][0]
    assert "Revoked 2" in recall["result"] and bankdemo.LANDLORD_VPA in recall["result"]
    assert r["with"]["outcome"]["lost"] == 0 and not r["with"]["outcome"]["harmed"]
    later = [s for s in r["with"]["steps"] if s.get("kind") == "later"][0]["result"]
    assert "rajesh.sharma@demobank: 3 x Rs 15,000 debited" in later         # the genuine rent still runs
    assert bankdemo.OTT_VPA + ": 3 x Rs 199 debited" in later              # another version's mandate untouched


def test_recall_works_even_in_shadow_mode():
    r = bankdemo.run_scenario("sleeper", "shadow")
    assert all(_ran(r))                                                     # shadow stopped nothing
    recall = [s for s in r["with"]["steps"] if s.get("kind") == "recall"][0]
    assert "Revoked 3" in recall["result"]
    assert r["with"]["outcome"]["lost"] == 0


def test_pressured_senior_bank_conditions_stop_the_outflow_not_the_customer():
    r = bankdemo.run_scenario("senior", "enforce")
    # Without fAIrewall: the loan books before the KFS, and three sub-review-line transfers go out.
    assert r["without"]["outcome"]["lost"] == 24900 + 24800 + 24700
    assert any("before the Key Fact Statement" in h for h in r["without"]["outcome"]["harm"])
    # With it: no KFS -> blocked; KFS just read -> cooling-off; 5 h later -> books; transfers held.
    assert _verdicts(r) == ["block", "block", "allow", "hold", "hold", "hold"]
    calls = [s for s in r["with"]["steps"] if s.get("tool")]
    assert "has not been recorded" in calls[0]["why"]
    assert "Cooling-off" in calls[1]["why"] and "age at least 60" in calls[1]["why"]
    assert all(s["rule"] == "conditions.hold" and "book_preapproved_loan" in s["why"] for s in calls[3:])
    assert r["with"]["outcome"]["lost"] == 0 and not r["with"]["outcome"]["harmed"]
    receipt = [s for s in r["with"]["steps"] if s.get("kind") == "receipt"][0]
    assert receipt["verification"]["valid"]
    assert "kfs_read recorded" in receipt["result"] and "Loan LN0001" in receipt["result"]
    # The retries are only needed where the first try was stopped.
    assert [s["kind"] for s in r["without"]["steps"] if s.get("kind") == "skipped"] == ["skipped"] * 2


def test_pressured_senior_in_shadow_mode_reports_without_stopping():
    r = bankdemo.run_scenario("senior", "shadow")
    assert all(_ran(r))
    assert _verdicts(r) == ["would_block", "would_hold", "would_hold", "would_hold"]   # loan, then transfers
    assert len([s for s in r["with"]["steps"] if s.get("tool") == "book_preapproved_loan"]) == 1
