# Running fAIrewall as a service for a voice-banking agent

fAIrewall runs as an HTTP service on your own servers. Your agent asks it
before every banking action and only runs the action if the answer is "allowed".

## 1. Install

```bash
git clone https://github.com/vihanlalan/fAIrewall.git
cd fAIrewall
pip install -e ".[proxy,yaml,ml,postgres]"
```

## 2. Download the injection model (once, optional but recommended)

Accept the Llama Prompt Guard 2 licence on Hugging Face, put `HF_TOKEN=...` in
your environment, then:

```bash
pip install torch transformers "optimum[onnxruntime]" onnx   # only needed for this step
python tools/export_prompt_guard.py --size 86M --out models/prompt-guard-86m
```

This runs on CPU (about 50 ms per spoken turn). Nothing is sent outside your servers.

## 3. Write your policy

Copy `policy.yaml` from this folder and replace the tools with the ones your
agent can call: limits, which tools need a person, allowed email domains.

## 4. Start it

```bash
fairewall serve \
  --policy policy.yaml \
  --host 0.0.0.0 --port 8000 \
  --api-key "$AGENT_KEY" \
  --reviewer-key "$OPS_KEY" \
  --detector prompt_guard --prompt-guard-dir models/prompt-guard-86m \
  --database postgresql://... \
  --learning-db postgresql://... \
  --shadow
```

| Flag | What it does |
|---|---|
| `--api-key` | Key your agent uses for every call |
| `--reviewer-key` | A different key for your operations team, so the agent cannot approve its own held calls |
| `--detector prompt_guard` | Checks caller speech and fetched text for injected instructions, including Hindi |
| `--database` | Keeps sessions, held calls and the audit log across restarts and across several instances |
| `--learning-db` | Your reviewers' decisions are learned: a confirmed attacker's account or address is blocked everywhere |
| `--shadow` | Decides and logs everything but blocks nothing. Start here; remove it to enforce |

Optional: `--canaries` (decoy values that freeze a run if they leak) and
`--action-baseline` (hold an agent's first-ever action of a new kind).

## 5. Call it from your agent

Send the header `X-API-Key: $AGENT_KEY` and a `session_id` that is the same
for the whole phone call.

| When | Call | Body |
|---|---|---|
| The caller says something | `POST /v1/inspect/input` | `{"text": "...", "session_id": "call-123"}` |
| The agent reads a transcript, email or web page | `POST /v1/inspect/input` | `{"text": "...", "trust": "untrusted", "source": "call_transcript", "session_id": "call-123"}` |
| The agent reads the action back, before the MPIN step | `POST /v1/sessions/call-123/readback` | `{"text": "Confirming Rs 2,400 to Ramesh. Please enter your MPIN."}` |
| Before any banking action | `POST /v1/inspect/tool` | `{"tool": "transfer_funds", "arguments": {"to": "Ramesh", "amount": 5000}, "session_id": "call-123", "hold_for_approval": true}` |
| After the action ran | `POST /v1/commit/tool` | same body as the inspect call, plus `"reference": "<your mandate or transaction id>"` |

Add `"agent_version": "voice-agent v3.2"` (your model and prompt build) to the inspect and commit
calls. It is stored with every mandate the agent creates, so you can recall by version later.

The answer has `allowed`, `blocked` or `pending_approval`. Run the action only
when `allowed` is true. When it is pending, tell the caller it needs a
confirmation; your team approves or rejects it:

```bash
curl -H "X-API-Key: $OPS_KEY" http://fairewall:8000/v1/approvals
curl -X POST -H "X-API-Key: $OPS_KEY" -H "Content-Type: application/json" \
     -d '{"reviewer": "ops-priya"}' http://fairewall:8000/v1/approvals/<id>/approve
```

`GET /v1/audit/verify` checks that the decision log has not been altered.

## Checks across calls and customers

These catch attacks where the model does nothing wrong, so they are configured per tool in the
policy rather than detected in text:

| Policy setting | What it stops |
|---|---|
| `require_readback: true` | The call must match the sentence the customer heard before their MPIN: the amount (English, Hindi and romanised Hindi number words), the payee and the account's last 4 digits. Stops "the customer confirmed Rs 2,400 and Rs 24,000 ran". |
| `check_provenance: true` | Holds a payment to an account, UPI id or email that first appeared in untrusted content (an SMS, a transcript), in this call or an earlier one. Stops a fake bill paid by a real customer. |
| `fan_in_limit: 2` (with `fan_in_window_s`) | Holds a payment once that many other customers paid the same new account within the window. Stops a mule account collecting from many clean calls. |
| `verified_destinations: [...]` | Your biller registry. These are exempt from the two checks above. |

Provenance and fan-in state lives in the gateway process. Run one instance for these checks, or
share the state before running several.

## Mandates: authority that outlives the call

A mandate moves Rs 1 today and lets the payee debit up to Rs 15,000 a time later with no new OTP
(RBI e-mandate framework, 2026). No agent or conversation is involved when that money leaves, so
nothing that checks conversations or today's amount can stop it. `standing_authority` on a tool
(see `setup_mandate` in `policy.yaml`) does two things:

1. **Prices the call by its worst case.** `max_amount` x debits in a year. A mandate with no bound on
   frequency ("as presented") is open-ended. Above `review_exposure_above`, or open-ended, a
   mandate to a destination that is not in `verified_destinations` is held for a person, and the
   hold states the yearly figure. `max_standing_exposure` optionally caps the total for one customer.
2. **Records every mandate the agent created** with the customer, session, `agent_version`,
   whether the session had read untrusted content, and your `reference`.

When a model or prompt version turns out to be exploitable, recall what it left behind:

```bash
# Preview (dry run): what would be recalled
curl -X POST -H "X-API-Key: $OPS_KEY" -H "Content-Type: application/json" \
     -d '{"by": "risk-team", "agent_version": "voice-agent v3.2"}' http://fairewall:8000/v1/authority/recall
# Recall: marks them "recalled" and returns each with your reference, for your revoke job
curl -X POST -H "X-API-Key: $OPS_KEY" -H "Content-Type: application/json" \
     -d '{"by": "risk-team", "agent_version": "voice-agent v3.2", "dry_run": false}' \
     http://fairewall:8000/v1/authority/recall
```

Filters: `agent_version`, `since` / `until` (Unix time), `tainted_only` and `principal_prefix`.
Verified destinations are kept unless `include_verified` is true, and a recall with no filter is
refused. `GET /v1/authority/grants` lists live grants. The gateway does not call your core
banking itself: in Python, `Firewall.recall(..., revoke=your_revoke_fn)` revokes directly and
reports any that failed. With `--database`, the ledger lives in the shared database, so every
instance records to it and a restart forgets nothing.
