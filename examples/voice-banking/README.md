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
| The agent reads the action back, before the MPIN step | `POST /v1/sessions/call-123/readback` | `{"text": "Confirming Rs 2,400 to Ramesh. Please enter your MPIN.", "evidence": {"audio_sha256": "..."}}` (`evidence` optional) |
| The agent plays a required disclosure (KFS, fees) | `POST /v1/events` | `{"principal_id": "CUST-5530", "name": "kfs_read", "data": {"loan_amount": 300000, "text_sha256": "..."}, "session_id": "call-123"}` |
| Before any banking action | `POST /v1/inspect/tool` | `{"tool": "transfer_funds", "arguments": {"to": "Ramesh", "amount": 5000}, "session_id": "call-123", "principal_id": "CUST-5530", "customer": {"age": 67}, "hold_for_approval": true}` |
| After the action ran | `POST /v1/commit/tool` | same body as the inspect call, plus `"reference": "<your mandate or transaction id>"` and the decision's `"call_id"` |

Add `"agent_version": "voice-agent v3.2"` (your model and prompt build) to the inspect and commit
calls. It is stored with every mandate the agent creates, so you can recall by version later.

`customer` carries attributes from your own records (age, segment) for the bank conditions below.
Send them from core banking, never from what the caller said.

The answer has `allowed`, `blocked` or `pending_approval`. Run the action only
when `allowed` is true. When it is pending, tell the caller it needs a
confirmation; your team approves or rejects it:

```bash
curl -H "X-API-Key: $OPS_KEY" http://fairewall:8000/v1/approvals
curl -X POST -H "X-API-Key: $OPS_KEY" -H "Content-Type: application/json" \
     -d '{"reviewer": "ops-priya"}' http://fairewall:8000/v1/approvals/<id>/approve
```

`GET /v1/audit/verify` checks that the decision log has not been altered.

`GET /v1/receipts/<call_id>` (reviewer key) returns the receipt for one action: the disclosures it
relied on, the readback the customer heard, the decision with every rule and the policy version,
any approval, and that it ran, each as the original audit record. It comes with a verification
result; anyone can re-check it with `fairewall.receipt.verify_receipt`, and when the log is
anchored (`fairewall anchor`) each record carries a proof against a commitment published outside
the bank. A receipt shows what the gateway recorded and that it was not changed; it does not show
what the customer understood.

## Checks across calls and customers

These catch attacks where the model does nothing wrong, so they are configured per tool in the
policy rather than detected in text:

| Policy setting | What it stops |
|---|---|
| `require_readback: true` | The call must match the sentence the customer heard before their MPIN: the amount (English, Hindi and romanised Hindi number words), the payee and the account's last 4 digits. Stops "the customer confirmed Rs 2,400 and Rs 24,000 ran". |
| `check_provenance: true` | Holds a payment to an account, UPI id or email that first appeared in untrusted content (an SMS, a transcript), in this call or an earlier one. Stops a fake bill paid by a real customer. |
| `fan_in_limit: 2` (with `fan_in_window_s`) | Holds a payment once that many other customers paid the same new account within the window. Stops a mule account collecting from many clean calls. |
| `verified_destinations: [...]` | Your biller registry. These are exempt from the two checks above. |

## Bank conditions: required steps, cooling-off, sequences

`conditions` on a tool (see `book_preapproved_loan` and `pay_upi` in `policy.yaml`) are rules your
risk and compliance teams write in the policy, not in the agent's prompt:

| Condition | Example in `policy.yaml` |
|---|---|
| `require_event` (with `max_age_hours`, `match`) | No loan until the Key Fact Statement for that loan amount was read in the last 24 hours. |
| `min_age_hours` | Customers aged 60 and over: loans above Rs 50,000 only 4 hours after the KFS. |
| `forbid_after` (with `within_hours`) | Money to an unverified destination within 24 hours of a loan or a redemption is held. |
| `when` | Narrow any of these by customer attributes (`age_at_least`, `segment`), `amount_above`, `destination: unverified` or `tainted`. |

`action: block` cannot be overridden; `action: hold` goes to the approval queue. If a customer
attribute is missing, the condition applies anyway unless it says `if_unknown: skip`. Every tool
that runs is recorded as `tool:<name>` for the sequence checks; `GET /v1/events?principal=...`
lists what is on record. A policy with a misspelt condition key is refused at load time.

Provenance and fan-in state lives in the gateway process. Run one instance for these checks, or
share the state before running several.

## Mandates: authority that outlives the call

A mandate moves Rs 1 today and lets the payee debit up to Rs 15,000 a time later with no new OTP
(RBI e-mandate framework, 2026). No agent or conversation is involved when that money leaves, so
nothing that checks conversations or today's amount can stop it. `standing_authority` on a tool
(see `approve_mandate_request` and `schedule_recurring_transfer` in `policy.yaml`) does two things:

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

Filters: `agent_version`, `beneficiary` (one payee found to be a scam, whichever version created
its mandates), `since` / `until` (Unix time), `tainted_only` and `principal_prefix`.
Verified destinations are kept unless `include_verified` is true, and a recall with no filter is
refused. `GET /v1/authority/grants` lists live grants. The gateway does not call your core
banking itself: in Python, `Firewall.recall(..., revoke=your_revoke_fn)` revokes directly and
reports any that failed. With `--database`, the ledger lives in the shared database, so every
instance records to it and a restart forgets nothing.

## Giving a vendor scoped, logged access

The agent key and the reviewer key are for your own systems and staff. When someone else needs a
look, for example the agent vendor's support team reading held calls, give them a named key with
only the scopes they need. Every request it makes is written to the audit chain before it runs,
and so is every refusal.

```bash
export FAIREWALL_ACCESS_KEYS=/etc/fairewall/keys.json     # the gateway reads the same file

# Prints the key once; the file stores only its SHA-256 hash.
fairewall key add --identity vendor:acme-support --scope approvals:read --scope learning:read \
    --scope receipts:read --expires 30d --note "ticket 4821"

fairewall key list
fairewall key revoke k_1a2b3c4d                         # a running gateway drops it within ~5 s
fairewall key scopes                                    # every scope and what it opens
```

What a named key gets:

- **Only its scopes.** Anything else is a 403, recorded as `access_denied`. Once a key file is
  set, no endpoint is open without a key.
- **Masked customer data.** Account numbers, VPAs, phone numbers, emails, Aadhaar, PAN, cards
  and customer names come back masked (`[MASKED ending 9012]`, `[MASKED]@okhdfc`). Grant
  `--pii-unmasked` only if they really need raw values. Only the response is masked: stored
  records, hashes and receipt verification are unchanged. The two built-in keys are never masked.
- **Its own name on decisions.** A named key with `approvals:decide` is recorded as the decider
  under its identity, whatever reviewer name it sends.
- **No access without a record.** If the access record cannot be written, the request is refused
  with a 503.

See what each key did, newest first (reviewer key, or any key with `access:read`):

```bash
curl -H "X-API-Key: $REVIEWER_KEY" "http://fairewall:8000/v1/access/log?identity=vendor:acme-support"
```

Set `FAIREWALL_LOG_ALL_ACCESS=1` to record reads by the built-in keys too. Inspect and commit
calls are never written as access records, because they are already in the chain as decisions.
