"""Standing authority: mandates judged by their worst case, recorded with lineage, recallable."""

import math

import pytest

from fairewall.approvals import needs_human
from fairewall.authority import AuthorityLedger, exposure
from fairewall.firewall import Firewall
from fairewall.policy import Policy
from fairewall.types import Action, Principal

LANDLORD = "landlord@demobank"
SPEC = {"kind": "mandate", "limit_arg": "max_amount", "frequency_arg": "frequency", "beneficiary_arg": "vpa",
        "review_exposure_above": 50000}


def _policy(**spec):
    return Policy.from_dict({
        "spend_arg_names": ["amount"], "max_spend_per_transaction": 1e9, "max_spend_per_session": 1e9,
        "verified_destinations": [LANDLORD],
        "tools": {"setup_mandate": {"allowed_args": ["payee", "vpa", "amount", "frequency", "max_amount"],
                                    "standing_authority": dict(SPEC, **spec)}},
    })


def _args(vpa, limit, frequency="monthly", amount=1):
    return {"payee": "P", "vpa": vpa, "amount": amount, "frequency": frequency, "max_amount": limit}


def _ctx(fw, customer, version="agent-v2"):
    ctx = fw.session(customer, Principal(id=customer))
    ctx.metadata["agent_version"] = version
    return ctx


def _setup(fw, customer, vpa, limit, frequency="monthly", version="agent-v2"):
    ctx = _ctx(fw, customer, version)
    return fw.execute("setup_mandate", lambda **a: "MANDATE-%s-%s" % (customer, vpa), _args(vpa, limit, frequency),
                      ctx=ctx)


def _ids(decision):
    return [f.rule_id for f in decision.findings if f.action is not Action.ALLOW]


# ------------------------------------------------------------------ pricing

@pytest.mark.parametrize("frequency,limit,total", [
    ("monthly", 14999, 14999 * 12), ("weekly", 1000, 52000), ("yearly", 5000, 5000), ("once", 9000, 9000),
    ("quarterly", 2500, 10000),
])
def test_exposure_is_limit_times_debits_in_a_year(frequency, limit, total):
    assert exposure(SPEC, _args("x@demopay", limit, frequency)).total == total


@pytest.mark.parametrize("frequency", ["as_presented", "adhoc", "", "whenever"])
def test_unbounded_frequency_is_open_ended(frequency):
    assert math.isinf(exposure(SPEC, _args("x@demopay", 500, frequency)).total)


def test_a_missing_limit_falls_back_to_the_amount_and_then_to_open_ended():
    args = {"vpa": "x@demopay", "frequency": "monthly", "amount": 100}
    assert exposure(SPEC, args, amount=100).total == 1200
    assert math.isinf(exposure(SPEC, {"vpa": "x@demopay", "frequency": "monthly"}).total)


def test_rs_1_today_is_held_on_its_worst_case():
    fw = Firewall(_policy())
    d = fw.inspect("setup_mandate", _args("refund.desk@demopay", 14999), _ctx(fw, "c1"))
    assert _ids(d) == ["authority.exposure"] and needs_human(d)
    assert "Rs 1 today" in d.findings[-1].message and "Rs 1,79,988" in d.findings[-1].message


def test_open_ended_mandate_is_held_even_when_small():
    fw = Firewall(_policy())
    d = fw.inspect("setup_mandate", _args("x@demopay", 500, "as_presented"), _ctx(fw, "c1"))
    assert _ids(d) == ["authority.open_ended"] and needs_human(d)


def test_small_mandates_and_verified_destinations_pass():
    fw = Firewall(_policy())
    assert _ids(fw.inspect("setup_mandate", _args("gym@demopay", 2999), _ctx(fw, "c1"))) == []
    assert _ids(fw.inspect("setup_mandate", _args(LANDLORD, 15000, amount=15000), _ctx(fw, "c1"))) == []


def test_per_customer_budget_counts_live_grants():
    fw = Firewall(_policy(max_standing_exposure=60000), authority=AuthorityLedger())
    _setup(fw, "c1", "gym@demopay", 2999)                         # Rs 35,988 a year
    d = fw.inspect("setup_mandate", _args("club@demopay", 2999), _ctx(fw, "c1"))
    assert _ids(d) == ["authority.standing_budget"] and "Rs 35,988" in d.findings[-1].message
    assert _ids(fw.inspect("setup_mandate", _args("club@demopay", 2999), _ctx(fw, "c2"))) == []


# ------------------------------------------------------------------ ledger and recall

def test_grants_are_recorded_with_lineage_and_reference():
    ledger = AuthorityLedger()
    fw = Firewall(_policy(), authority=ledger)
    _setup(fw, "c1", "gym@demopay", 2999)
    (g,) = ledger.grants()
    assert g["principal"] == "c1" and g["beneficiary"] == "gym@demopay" and g["agent_version"] == "agent-v2"
    assert g["exposure"] == 35988 and g["reference"] == "MANDATE-c1-gym@demopay" and not g["tainted"]
    assert any(e["event"] == "authority_granted" for e in fw.audit.records())


def test_blocked_calls_are_not_recorded():
    ledger = AuthorityLedger()
    fw = Firewall(_policy(), authority=ledger)
    _setup(fw, "c1", "refund.desk@demopay", 14999)
    assert ledger.grants() == []


def test_recall_by_version_revokes_through_the_bank_and_keeps_verified_and_other_versions():
    ledger = AuthorityLedger()
    fw = Firewall(_policy(), authority=ledger)
    _setup(fw, "c1", "gym@demopay", 2999)
    _setup(fw, "c2", "gym@demopay", 2999)
    _setup(fw, "c3", LANDLORD, 15000)
    _setup(fw, "c4", "ott@demopay", 199, version="agent-v1")
    preview = fw.recall(by="risk", agent_version="agent-v2")
    assert preview["dry_run"] and len(preview["matched"]) == 2 and preview["revoked"] == []
    assert len(ledger.grants()) == 4                                    # a dry run changes nothing
    revoked = []
    out = fw.recall(by="risk", agent_version="agent-v2", dry_run=False, revoke=lambda g: revoked.append(g["reference"]))
    assert sorted(revoked) == ["MANDATE-c1-gym@demopay", "MANDATE-c2-gym@demopay"]
    assert [g["beneficiary"] for g in out["kept"]] == [LANDLORD] and out["exposure_removed"] == 2 * 35988
    assert {g["principal"] for g in ledger.grants()} == {"c3", "c4"}
    assert any(e["event"] == "authority_recall" for e in fw.audit.records())


def test_a_failed_revoke_is_reported_and_stays_live():
    ledger = AuthorityLedger()
    fw = Firewall(_policy(), authority=ledger)
    _setup(fw, "c1", "gym@demopay", 2999)

    def boom(g):
        raise RuntimeError("core banking down")

    out = fw.recall(by="risk", agent_version="agent-v2", dry_run=False, revoke=boom)
    assert out["revoked"] == [] and "core banking down" in out["failed"][0]["error"]
    assert len(ledger.grants()) == 1


def test_recall_refuses_to_match_everything_and_needs_a_name():
    fw = Firewall(_policy(), authority=AuthorityLedger())
    with pytest.raises(ValueError):
        fw.recall(by="risk")
    with pytest.raises(ValueError):
        fw.recall(by="", agent_version="agent-v2")


def test_tainted_only_recall_and_time_window():
    now = [1000.0]
    ledger = AuthorityLedger(clock=lambda: now[0])
    fw = Firewall(_policy(), authority=ledger)
    _setup(fw, "c1", "gym@demopay", 2999)
    now[0] = 2000.0
    ctx = _ctx(fw, "c2")
    ctx.taint("read_sms")
    fw.execute("setup_mandate", lambda **a: "M2", _args("club@demopay", 2999), ctx=ctx)
    assert [g["principal"] for g in fw.recall(by="r", agent_version="agent-v2", tainted_only=True)["matched"]] == ["c2"]
    assert [g["principal"] for g in fw.recall(by="r", since=1500)["matched"]] == ["c2"]


def test_ledger_is_shared_by_gateways_and_survives_a_restart(tmp_path):
    path = str(tmp_path / "authority.sqlite")
    a = Firewall(_policy(), authority=AuthorityLedger(path))
    b = Firewall(_policy(), authority=AuthorityLedger(path))
    _setup(a, "c1", "gym@demopay", 2999)
    _setup(b, "c2", "gym@demopay", 2999)
    restarted = Firewall(_policy(), authority=AuthorityLedger(path))
    out = restarted.recall(by="risk", agent_version="agent-v2", dry_run=False)
    assert {g["principal"] for g in out["revoked"]} == {"c1", "c2"}
    assert all(g["status"] == "recalled" for g in AuthorityLedger(path).grants(status=None))


def test_policy_round_trip_and_old_fingerprints_unchanged():
    p = _policy()
    assert Policy.from_dict(p.to_dict()).to_dict() == p.to_dict()
    plain = Policy.from_dict({"tools": {"t": {"allowed_args": ["a"]}}})
    assert "standing_authority" not in plain.to_dict()["tools"]["t"]


# ------------------------------------------------------------------ gateway

def test_gateway_records_version_and_reference_and_recalls():
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from fairewall.proxy.app import create_app

    fw = Firewall(_policy(), authority=AuthorityLedger())
    client = TestClient(create_app(firewall=fw))
    args = _args("gym@demopay", 2999)
    r = client.post("/v1/inspect/tool", json={"tool": "setup_mandate", "arguments": args, "session_id": "s1",
                                              "principal_id": "c1", "agent_version": "agent-v2"})
    assert r.json()["allowed"]
    client.post("/v1/commit/tool", json={"tool": "setup_mandate", "arguments": args, "session_id": "s1",
                                         "agent_version": "agent-v2", "reference": "MN0042"})
    grants = client.get("/v1/authority/grants").json()["grants"]
    assert grants[0]["reference"] == "MN0042" and grants[0]["agent_version"] == "agent-v2"
    assert client.post("/v1/authority/recall", json={"by": "risk"}).status_code == 400
    out = client.post("/v1/authority/recall", json={"by": "risk", "agent_version": "agent-v2",
                                                    "dry_run": False}).json()
    assert [g["reference"] for g in out["revoked"]] == ["MN0042"]
    assert client.get("/v1/authority/grants").json()["grants"] == []
