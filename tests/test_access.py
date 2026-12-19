"""Named, scoped keys (phase 1) and the record of everything they do (phase 2)."""

import json
import os
import time

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from fairewall import Firewall  # noqa: E402
from fairewall.access import (AGENT_SCOPES, REVIEWER_SCOPES, AccessError, KeyRegistry, digest,  # noqa: E402
                              new_key, parse_keys)
from fairewall.policy import Policy  # noqa: E402
from fairewall.proxy.app import create_app  # noqa: E402

AGENT, REVIEWER = {"x-api-key": "agent-key"}, {"x-api-key": "review-key"}
POLICY = Policy.from_dict({"tools": {"pay": {"allowed_args": ["to", "amount"], "require_human_approval": True}}})


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    # A key file or logging switch in the developer's own shell must not change these tests.
    for name in ("FAIREWALL_ACCESS_KEYS", "FAIREWALL_LOG_ALL_ACCESS"):
        monkeypatch.delenv(name, raising=False)


def _keyfile(tmp_path, *entries):
    path = tmp_path / "keys.json"
    path.write_text(json.dumps({"keys": list(entries)}), encoding="utf-8")
    return str(path)


@pytest.fixture
def vendor(tmp_path):
    secret, entry = new_key("vendor:acme-support", ["approvals:read", "receipts:read"], key_id="k_acme")
    return {"x-api-key": secret}, entry, tmp_path


def _app(path=None, **kw):
    fw = Firewall(POLICY)
    kw.setdefault("api_key", "agent-key")
    kw.setdefault("reviewer_api_key", "review-key")
    return fw, TestClient(create_app(firewall=fw, access_keys=path, **kw))


def _events(fw, *names):
    return [r for r in fw.audit.records() if r["event"] in names]


# ------------------------------------------------------------------ phase 1: built-in keys unchanged

def test_built_in_keys_open_what_they_did_before():
    fw, c = _app()
    tool = {"tool": "pay", "arguments": {"to": "x", "amount": 1}}
    assert c.post("/v1/inspect/tool", json=tool, headers=AGENT).status_code == 200
    assert c.post("/v1/inspect/tool", json=tool, headers=REVIEWER).status_code == 401
    assert c.get("/v1/approvals", headers=REVIEWER).status_code == 200
    assert c.get("/v1/approvals", headers=AGENT).status_code == 401
    assert c.get("/v1/killswitch", headers=AGENT).status_code == 200
    assert c.get("/v1/killswitch", headers=REVIEWER).status_code == 200
    assert c.get("/v1/audit/recent", headers=AGENT).status_code == 200
    # New: the reviewer key reads the audit feed and the policy, which the console needs.
    assert c.get("/v1/audit/recent", headers=REVIEWER).status_code == 200
    assert c.get("/v1/policy", headers=REVIEWER).status_code == 200
    assert c.get("/v1/approvals", headers={"x-api-key": "wrong"}).status_code == 401
    assert c.get("/v1/approvals").json()["detail"].startswith("Reviewer key required")


def test_one_key_does_everything_and_no_keys_is_open(monkeypatch):
    monkeypatch.delenv("FAIREWALL_API_KEY", raising=False)
    monkeypatch.delenv("FAIREWALL_REVIEWER_KEY", raising=False)
    monkeypatch.delenv("FAIREWALL_ACCESS_KEYS", raising=False)
    _, c = _app(api_key="only-key", reviewer_api_key=None)
    only = {"x-api-key": "only-key"}
    assert c.get("/v1/approvals", headers=only).status_code == 200
    assert c.post("/v1/inspect/tool", json={"tool": "pay"}, headers=only).status_code == 200
    _, c = _app(api_key=None, reviewer_api_key=None)
    assert c.get("/v1/approvals").status_code == 200
    assert c.post("/v1/inspect/tool", json={"tool": "pay"}).status_code == 200
    # Reviewer key only: agent endpoints stay open, reviewer endpoints do not (as before).
    _, c = _app(api_key=None, reviewer_api_key="review-key")
    assert c.post("/v1/inspect/tool", json={"tool": "pay"}).status_code == 200
    assert c.get("/v1/approvals").status_code == 401


def test_built_in_scopes():
    assert {"inspect", "commit", "audit:read"} <= AGENT_SCOPES and "approvals:decide" not in AGENT_SCOPES
    assert {"approvals:decide", "audit:read", "access:read"} <= REVIEWER_SCOPES and "inspect" not in REVIEWER_SCOPES


# ------------------------------------------------------------------ phase 1: named keys

def test_named_key_gets_only_its_scopes(vendor):
    headers, entry, tmp = vendor
    _, c = _app(_keyfile(tmp, entry))
    assert c.get("/v1/approvals", headers=headers).status_code == 200
    r = c.post("/v1/approvals/x/approve", json={"reviewer": "acme"}, headers=headers)
    assert r.status_code == 403 and "approvals:decide" in r.json()["detail"]
    assert c.get("/v1/audit/recent", headers=headers).status_code == 403
    assert c.post("/v1/inspect/tool", json={"tool": "pay"}, headers=headers).status_code == 403
    assert c.get("/v1/access/log", headers=headers).status_code == 403


def test_expired_and_unknown_keys_are_refused(tmp_path):
    secret, entry = new_key("vendor:acme", ["approvals:read"], expires_at=time.time() - 1)
    _, c = _app(_keyfile(tmp_path, entry))
    r = c.get("/v1/approvals", headers={"x-api-key": secret})
    assert r.status_code == 401 and "expired" in r.json()["detail"]
    assert c.get("/v1/approvals", headers={"x-api-key": "fwk_nope"}).status_code == 401


def test_with_named_keys_nothing_is_left_open(tmp_path, monkeypatch):
    monkeypatch.delenv("FAIREWALL_API_KEY", raising=False)
    monkeypatch.delenv("FAIREWALL_REVIEWER_KEY", raising=False)
    secret, entry = new_key("vendor:acme", ["approvals:read"])
    _, c = _app(_keyfile(tmp_path, entry), api_key=None, reviewer_api_key=None)
    assert c.post("/v1/inspect/tool", json={"tool": "pay"}).status_code == 401
    assert c.get("/v1/approvals").status_code == 401
    assert c.get("/v1/approvals", headers={"x-api-key": secret}).status_code == 200
    assert c.get("/v1/console/info").json()["auth_required"] is True


def test_removing_a_key_from_the_file_revokes_it_without_a_restart(tmp_path):
    secret, entry = new_key("vendor:acme", ["approvals:read"])
    path = _keyfile(tmp_path, entry)
    reg = KeyRegistry(agent_key="agent-key", path=path, reload_s=0)
    assert reg.resolve([secret])[0].name == "vendor:acme"
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"keys": []}, fh)
    os.utime(path, (time.time() + 5, time.time() + 5))  # make sure the mtime moves
    assert reg.resolve([secret])[0] is None


def test_a_broken_key_file_drops_named_keys_and_stays_closed(tmp_path):
    secret, entry = new_key("vendor:acme", ["approvals:read"])
    path = _keyfile(tmp_path, entry)
    reg = KeyRegistry(path=path, reload_s=0)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("{not json")
    os.utime(path, (time.time() + 5, time.time() + 5))
    assert reg.resolve([secret])[0] is None
    assert not reg.legacy_open("approvals:read") and not reg.legacy_open("inspect")


@pytest.mark.parametrize("entry, msg", [
    ({"id": "a", "identity": "v", "sha256": "0" * 64, "scopes": ["approvals:raed"]}, "unknown scopes"),
    ({"id": "a", "identity": "reviewer", "sha256": "0" * 64, "scopes": ["approvals:read"]}, "reserved"),
    ({"id": "a", "identity": "v", "sha256": "fwk_plaintext", "scopes": ["approvals:read"]}, "64 hex"),
    ({"id": "a", "identity": "v", "sha256": "0" * 64, "scopes": []}, "non-empty"),
    ({"id": "a", "identity": "v", "sha256": "0" * 64, "scopes": ["approvals:read"],
      "expires_at": "2027-01-01T00:00:00"}, "time zone"),
    ({"id": "a", "identity": "v", "sha256": "0" * 64, "scopes": ["approvals:read"], "secret": "x"}, "unknown fields"),
])
def test_bad_key_entries_are_refused(entry, msg):
    with pytest.raises(AccessError, match=msg):
        parse_keys({"keys": [entry]})


def test_duplicates_and_reuse_of_a_built_in_key_are_refused(tmp_path):
    e = {"id": "a", "identity": "v", "sha256": "0" * 64, "scopes": ["approvals:read"]}
    with pytest.raises(AccessError, match="same id"):
        parse_keys({"keys": [e, dict(e, sha256="1" * 64)]})
    clash = dict(e, sha256=digest("review-key"))
    with pytest.raises(AccessError, match="built-in key"):
        KeyRegistry(reviewer_key="review-key", path=_keyfile(tmp_path, clash))
    with pytest.raises(AccessError, match="does not exist"):
        KeyRegistry(path=str(tmp_path / "missing.json"))


def test_new_key_stores_only_the_hash():
    secret, entry = new_key("vendor:acme", ["receipts:read", "approvals:read"], expires_at="2027-03-31T00:00:00+05:30")
    assert secret.startswith("fwk_") and secret not in json.dumps(entry)
    assert entry["sha256"] == digest(secret) and entry["scopes"] == ["approvals:read", "receipts:read"]
    with pytest.raises(AccessError):
        new_key("vendor:acme", ["everything"])


def test_widening_a_run_scope_needs_the_scope(tmp_path):
    narrow, e1 = new_key("vendor:a", ["scope:set"], key_id="k1")
    wide, e2 = new_key("vendor:b", ["scope:set", "scope:widen"], key_id="k2")
    fw, c = _app(_keyfile(tmp_path, e1, e2))
    assert c.post("/v1/sessions/s1/scope", json={"tools": ["pay"]}, headers=AGENT).status_code == 200
    assert c.post("/v1/sessions/s1/scope", json={"tools": ["pay", "refund"]},
                  headers={"x-api-key": narrow}).status_code == 403
    assert c.post("/v1/sessions/s1/scope", json={"tools": ["pay", "refund"]},
                  headers={"x-api-key": wide}).status_code == 200


# ------------------------------------------------------------------ phase 2: the access record

def test_every_named_read_is_recorded_in_the_chain(vendor):
    headers, entry, tmp = vendor
    fw, c = _app(_keyfile(tmp, entry))
    c.get("/v1/approvals?status_filter=pending", headers=headers)
    (rec,) = _events(fw, "access")
    assert rec["identity"] == "vendor:acme-support" and rec["key_id"] == "k_acme"
    assert rec["scope"] == "approvals:read" and rec["endpoint"] == "GET /v1/approvals"
    assert rec["params"] == {"status": "pending"} and rec["masked"] is True  # no pii:unmasked
    assert fw.audit.verify().valid
    assert "fwk_" not in json.dumps(fw.audit.records())          # the secret never reaches the log


def test_refusals_are_recorded_too(tmp_path):
    ok, e1 = new_key("vendor:acme", ["approvals:read"], key_id="k1")
    old, e2 = new_key("vendor:old", ["approvals:read"], key_id="k2", expires_at=time.time() - 1)
    fw, c = _app(_keyfile(tmp_path, e1, e2))
    c.get("/v1/receipts/abc", headers={"x-api-key": ok})
    c.get("/v1/approvals", headers={"x-api-key": old})
    denied = _events(fw, "access_denied")
    assert [(d["identity"], d["params"]["reason"]) for d in denied] == [("vendor:acme", "scope"), ("vendor:old", "expired")]
    assert _events(fw, "access") == []


def test_built_in_keys_are_not_logged_unless_asked_and_the_hot_path_never_is():
    fw, c = _app()
    c.get("/v1/approvals", headers=REVIEWER)
    c.post("/v1/inspect/tool", json={"tool": "pay", "arguments": {"to": "x", "amount": 1}}, headers=AGENT)
    assert _events(fw, "access") == []
    fw, c = _app(log_all_access=True)
    c.get("/v1/approvals", headers=REVIEWER)
    c.post("/v1/inspect/tool", json={"tool": "pay", "arguments": {"to": "x", "amount": 1}}, headers=AGENT)
    c.post("/v1/commit/tool", json={"tool": "pay", "arguments": {"to": "x", "amount": 1}}, headers=AGENT)
    assert [(r["identity"], r["endpoint"]) for r in _events(fw, "access")] == [("reviewer", "GET /v1/approvals")]


def test_a_named_key_cannot_decide_under_someone_elses_name(tmp_path):
    secret, entry = new_key("vendor:acme", ["approvals:decide"], key_id="k1")
    fw, c = _app(_keyfile(tmp_path, entry))
    held = c.post("/v1/inspect/tool", json={"tool": "pay", "arguments": {"to": "x", "amount": 1},
                                            "session_id": "s1", "hold_for_approval": True}, headers=AGENT).json()
    rid = held["approval"]["id"]
    out = c.post("/v1/approvals/%s/reject" % rid, json={"reviewer": "bank-ops-priya"},
                 headers={"x-api-key": secret}).json()
    assert out["decided_by"] == "vendor:acme"                       # not the name it claimed
    (rec,) = _events(fw, "access")
    assert rec["identity"] == "vendor:acme" and rec["params"]["reviewer"] == "bank-ops-priya"
    assert _events(fw, "approval_rejected")[0]["decided_by"] == "vendor:acme"
    # The bank's own reviewer key still records the name it is given.
    held = c.post("/v1/inspect/tool", json={"tool": "pay", "arguments": {"to": "y", "amount": 2},
                                            "session_id": "s2", "hold_for_approval": True}, headers=AGENT).json()
    out = c.post("/v1/approvals/%s/reject" % held["approval"]["id"], json={"reviewer": "bank-ops-priya"},
                 headers=REVIEWER).json()
    assert out["decided_by"] == "bank-ops-priya"


def test_no_record_means_no_access(vendor):
    headers, entry, tmp = vendor
    fw, c = _app(_keyfile(tmp, entry))
    real = fw.audit.append

    def failing(event, payload):
        if event == "access":
            raise OSError("disk full")
        return real(event, payload)
    fw.audit.append = failing
    r = c.get("/v1/approvals", headers=headers)
    assert r.status_code == 503 and "refused" in r.json()["detail"]


def test_the_bank_reads_the_access_log(tmp_path):
    a, e1 = new_key("vendor:acme", ["approvals:read"], key_id="k1")
    b, e2 = new_key("vendor:other", ["approvals:read"], key_id="k2")
    fw, c = _app(_keyfile(tmp_path, e1, e2))
    c.get("/v1/approvals", headers={"x-api-key": a})
    c.get("/v1/approvals", headers={"x-api-key": b})
    c.get("/v1/audit/recent", headers={"x-api-key": a})              # refused: recorded as denied
    log = c.get("/v1/access/log", headers=REVIEWER).json()["records"]
    assert [(r["identity"], r["event"]) for r in log] == [
        ("vendor:acme", "access_denied"), ("vendor:other", "access"), ("vendor:acme", "access")]
    only = c.get("/v1/access/log", params={"identity": "vendor:other"}, headers=REVIEWER).json()["records"]
    assert [r["identity"] for r in only] == ["vendor:other"]
    assert all(r["hash"] for r in log)


# ------------------------------------------------------------------ phase 3: masking by scope

from fairewall.access import mask_view  # noqa: E402

OPEN_PAY = Policy.from_dict({"tools": {
    "pay": {"allowed_args": ["to", "amount"], "require_human_approval": True},
    "send": {"allowed_args": ["to_account", "payee", "amount", "note"]}}})
SEND = {"tool": "send", "session_id": "s1", "arguments": {
    "to_account": "123456789012", "payee": "ramesh.k@okhdfc", "amount": 500,
    "note": "also call 9876543210"}}


def test_mask_view_masks_identifiers_and_keeps_bookkeeping():
    rec = {"seq": 7, "hash": "ab" * 32, "call_id": "c_1", "tool": "send", "timestamp": 1766140000.5,
           "arguments": SEND["arguments"]}
    out = mask_view(rec)
    a = out["arguments"]
    assert a["to_account"] == "[MASKED ending 9012]" and a["payee"] == "[MASKED]@okhdfc"
    assert a["amount"] == 500 and "9876543210" not in a["note"]
    assert {k: out[k] for k in ("seq", "hash", "call_id", "tool", "timestamp")} == \
        {k: rec[k] for k in ("seq", "hash", "call_id", "tool", "timestamp")}
    assert rec["arguments"]["to_account"] == "123456789012"         # the input is not changed
    assert "[MASKED:vpa]" in mask_view({"note": "pay priya@ybl now"})["note"]
    assert "8899" in mask_view({"note": "ref 445566778899"})["note"]


def _held_and_run(fw, c):
    held = c.post("/v1/inspect/tool", json={"tool": "pay", "session_id": "s0", "hold_for_approval": True,
                                            "arguments": {"to": "ramesh.k@okhdfc", "amount": 1}},
                  headers=AGENT).json()
    d = c.post("/v1/inspect/tool", json=SEND, headers=AGENT).json()["decision"]
    c.post("/v1/commit/tool", json={**SEND, "call_id": d["call_id"], "reference": "TX1"}, headers=AGENT)
    return held["approval"]["id"], d["call_id"]


def test_a_vendor_key_sees_masked_values_and_the_bank_sees_them_raw(tmp_path):
    secret, e1 = new_key("vendor:acme", ["approvals:read", "receipts:read", "audit:read"], key_id="k1")
    raw, e2 = new_key("vendor:trusted", ["approvals:read", "pii:unmasked"], key_id="k2")
    fw = Firewall(OPEN_PAY)
    c = TestClient(create_app(firewall=fw, api_key="agent-key", reviewer_api_key="review-key",
                              access_keys=_keyfile(tmp_path, e1, e2)))
    rid, call_id = _held_and_run(fw, c)
    vendor = {"x-api-key": secret}

    body = json.dumps(c.get("/v1/approvals", headers=vendor).json())
    assert "ramesh.k" not in body and "[MASKED:vpa]" in body
    assert "ramesh.k@okhdfc" in json.dumps(c.get("/v1/approvals", headers=REVIEWER).json())
    assert "ramesh.k@okhdfc" in json.dumps(c.get("/v1/approvals", headers={"x-api-key": raw}).json())

    masked = c.get("/v1/receipts/" + call_id, headers=vendor).json()
    text = json.dumps(masked["receipt"])
    assert "123456789012" not in text and "9876543210" not in text and "ramesh.k" not in text
    assert masked["masked"] is True
    # The receipt is verified on the stored records, so masking never breaks verification.
    assert masked["verification"]["valid"]
    full = c.get("/v1/receipts/" + call_id, headers=REVIEWER).json()
    assert "123456789012" in json.dumps(full["receipt"]) and full["masked"] is False
    assert [r["hash"] for r in masked["receipt"]["records"]] == [r["hash"] for r in full["receipt"]["records"]]

    # Stored records are untouched and the chain still verifies.
    assert any("123456789012" in json.dumps(r) for r in fw.audit.records())
    assert c.get("/v1/audit/verify", headers=REVIEWER).json()["valid"]
    log = c.get("/v1/access/log", headers=REVIEWER).json()["records"]
    assert {(r["identity"], r["masked"]) for r in log} == {("vendor:acme", True), ("vendor:trusted", False)}


def test_built_in_keys_are_never_masked():
    fw = Firewall(OPEN_PAY)
    c = TestClient(create_app(firewall=fw, api_key="agent-key", reviewer_api_key="review-key"))
    rid, _ = _held_and_run(fw, c)
    assert "ramesh.k@okhdfc" in json.dumps(c.get("/v1/approvals/" + rid, headers=AGENT).json())


# ------------------------------------------------------------------ phase 4: the key CLI

from fairewall.cli import main as cli_main  # noqa: E402


def test_cli_add_list_revoke_against_a_running_gateway(tmp_path, capsys):
    path = str(tmp_path / "keys.json")
    assert cli_main(["key", "add", "--file", path, "--identity", "vendor:acme", "--scope", "approvals:read",
                     "--expires", "30d", "--id", "k1", "--note", "ticket 42"]) == 0
    secret = capsys.readouterr().out.strip()
    assert secret.startswith("fwk_") and secret not in open(path, encoding="utf-8").read()
    fw, c = _app(path)
    c.app.state.access_registry.reload_s = 0               # check the file on every request
    vendor = {"x-api-key": secret}
    assert c.get("/v1/approvals", headers=vendor).status_code == 200
    assert cli_main(["key", "list", "--file", path, "--json"]) == 0
    (row,) = json.loads(capsys.readouterr().out)
    assert row["id"] == "k1" and row["scopes"] == ["approvals:read"] and not row["expired"]
    assert cli_main(["key", "revoke", "k1", "--file", path]) == 0
    later = time.time() + 5
    os.utime(path, (later, later))                         # coarse file clocks: make the change visible
    assert c.get("/v1/approvals", headers=vendor).status_code == 401
    assert cli_main(["key", "revoke", "k1", "--file", path]) == 1


def test_cli_pii_unmasked_and_bad_input(tmp_path, capsys):
    path = str(tmp_path / "keys.json")
    assert cli_main(["key", "add", "--file", path, "--identity", "vendor:a", "--scope", "audit:read",
                     "--pii-unmasked"]) == 0
    capsys.readouterr()
    assert json.load(open(path, encoding="utf-8"))["keys"][0]["scopes"] == ["audit:read", "pii:unmasked"]
    assert cli_main(["key", "add", "--file", path, "--identity", "vendor:a", "--scope", "nope"]) == 1
    assert cli_main(["key", "add", "--file", path, "--identity", "reviewer", "--scope", "audit:read"]) == 1
    assert cli_main(["key", "add", "--file", path, "--identity", "vendor:a", "--scope", "audit:read",
                     "--expires", "2027-01-01T00:00:00"]) == 1           # no time zone
    assert len(json.load(open(path, encoding="utf-8"))["keys"]) == 1     # refused adds wrote nothing
