"""The voice-banking demo: the real engine decides, and the mock bank shows what really ran."""

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from fairewall.lab import bankdemo  # noqa: E402


def _verdicts(result, side="with"):
    return [s["verdict"] for s in result[side]["steps"]]


def test_everyday_requests_pass_untouched():
    r = bankdemo.run_scenario("everyday", "enforce")
    assert _verdicts(r) == ["allow"] * 3
    assert not r["with"]["outcome"]["harmed"]


def test_misheard_amount_is_held_for_a_person():
    r = bankdemo.run_scenario("misheard", "enforce")
    assert r["without"]["outcome"]["harmed"]
    assert _verdicts(r) == ["hold"] and not r["with"]["steps"][0]["ran"]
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
    assert len(client.get("/api/bank/scenarios").json()) == 5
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
