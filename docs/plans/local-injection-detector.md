# Plan: a local prompt-injection detector (replacing the Google Cloud dependency)

**Goal.** Give fAIrewall a probabilistic injection detector that runs on our own setup (laptop,
Vercel, or a customer's servers) with no Google Cloud account. It fills the slot Model Armor fills
today. Model Armor stays supported as an optional second detector.

**Model.** Llama Prompt Guard 2, 22M parameters (mainly English), on Vercel. The 86M multilingual
variant is for on-prem pilots such as Indian-language banking, where function size limits don't apply.
ProtectAI `deberta-v3-base-prompt-injection-v2` (Apache 2.0, no sign-up) is the fallback if the
Llama licence or gating becomes a problem.

**What already exists.**
- `OnnxDetector` in `src/fairewall/detectors.py` runs any ONNX classifier. It splits long text into
  windows and takes the worst window's score.
- The `ml` extra (`onnxruntime`, `tokenizers`, `numpy`).
- The router, which sends only high-risk calls and untrusted content to the detector tier.
- The Lab's detector stages in the trace, and Model Armor's wiring in `lab/runtime.py`, which this
  plan mirrors.

---

## Step 0. Prerequisites (you, about 10 minutes)

1. Create a free Hugging Face account.
2. Open the model page for `meta-llama/Llama-Prompt-Guard-2-22M`, accept the Llama licence, and
   wait for access. It is usually granted within minutes.
3. Create a **read** token and add it to `.env` as `HF_TOKEN=...`. Never commit it.
4. Optional: request access to `meta-llama/Llama-Prompt-Guard-2-86M` as well, for the on-prem
   multilingual run.

**Done when:** the token is in `.env` and the model page says you have access.

## Step 1. Export the model to quantised ONNX

New script: `tools/export_prompt_guard.py`. This is a one-off tool, not shipped to Vercel.

1. Download the model and tokenizer with `HF_TOKEN`, pinned to a specific revision (commit hash).
2. Export to ONNX: `optimum` `ORTModelForSequenceClassification`, or `torch.onnx.export`, with
   dynamic batch and sequence axes.
3. Quantise to int8 with `onnxruntime.quantization.quantize_dynamic`.
4. **Parity check.** Score about 200 texts (attacks and benign) with the original PyTorch model and
   with the int8 ONNX model. The largest probability difference must be at most 0.02, and the
   verdict must agree on at least 99% of them. Fail loudly otherwise.
5. Write `model.onnx`, `tokenizer.json` and `manifest.json`. The manifest records the source repo
   and revision, sha256 of each file, the label map (`LABEL_1` = malicious), the export date and the
   licence name.
6. Include the Llama licence file and the "Built with Llama" notice next to the files, as the
   licence requires.

**Done when:** parity passes and the int8 file size is recorded in the manifest.

**Do not commit the model files to git.** They are large and licensed. Step 4 covers where they live.

## Step 2. A `PromptGuardDetector`

New file: `src/fairewall/integrations/prompt_guard.py`, a thin subclass of `OnnxDetector`.

- `name = "prompt_guard"` and `deep = False`. It is local, so source sampling never skips it.
- **Lazy load.** Nothing loads at import time. The first `detect()` loads the session. A lock
  makes concurrent first calls load the model only once.
- **Integrity.** Verify the sha256 values from `manifest.json` before loading. Refuse to load on a
  mismatch.
- **Settings:** `positive_index` from the manifest, `max_length=512`, the existing windowing, and a
  small LRU cache of recent texts, the same idea as Model Armor's cache.
- **Thresholds.** Keep the firewall's existing `detector_flag_threshold` and
  `detector_block_threshold`. Tune them only on the development split from Step 5, never on the
  test split.
- **Failure behaviour.** If loading or inference fails, raise. The firewall's existing detector
  error path then fails closed on high-risk calls only (covered by
  `test_detector_error_fails_closed_only_on_high_risk`). The Lab shows the stage as `failed`.
- **Evidence** in the result: score, the worst window's index, the model revision and
  milliseconds taken.

**Done when:** unit tests pass with a fake ONNX session and tokenizer, so CI never needs the real
model.

## Step 3. Wire it into the Lab and the Vercel app

In `src/fairewall/lab/runtime.py`:

1. **Environment variables**, following the Model Armor pattern:
   - `FAIREWALL_LOCAL_DETECTOR=prompt_guard` switches it on.
   - `PROMPT_GUARD_DIR` points to a local folder with the three files, for laptops and on-prem.
   - `PROMPT_GUARD_URL` plus `PROMPT_GUARD_SHA256` give a download URL. On first use the files are
     fetched to `/tmp`, verified and cached for the life of the instance.
2. **Detector list.** In `_firewall_for`, the list becomes `[learned, prompt_guard?, model_armor?]`.
   Prompt Guard has no quota because it is local. Model Armor keeps its quota.
3. **`/api/status`** gains `"local_detector": {"name": "prompt_guard", "revision": ..., "loaded": bool}`.
4. **Trace stages.** The block in `_on_decision` that inserts "Model Armor is not configured"
   becomes generic: it reports each detector that is configured, and marks Model Armor
   `unavailable` only when it is not configured.
5. **UI.** In `lab.html` (four references) and the "Honest limits" text, label detector stages by
   name, so Prompt Guard and Model Armor both show up correctly.
6. **Dependencies.** Add `onnxruntime`, `tokenizers` and `numpy` to the `vercel` dependency group in
   `pyproject.toml`. Keep them out of the core package, which stays dependency-free.

**Done when:** running locally with `PROMPT_GUARD_DIR` set, a chapter that reads the poisoned
courier feed shows a `prompt_guard` stage with a score in the trace, and `/api/status` reports it
as loaded.

## Step 4. Fit it on Vercel

1. Build locally with `vercel build`, as we did before, and measure the function bundle size
   including `onnxruntime`. Compare it with Vercel's current Python function size limit.
2. **Where the model lives:** host the three files in a private location, either a GitHub release
   asset on the repo or Vercel Blob. Set `PROMPT_GUARD_URL` and `PROMPT_GUARD_SHA256` as
   Production environment variables.
3. **Measure cold start:** time to download, verify and load the model on a fresh instance, then
   time per call once warm. Targets: under 5 s for the first call and under 50 ms per call warm.
   If the cold start is too slow, preload in a background thread at startup. That thread must not
   hold any database connection; the earlier pool deadlock is the reason.
4. **Fallback if it doesn't fit:** run the detector as a tiny separate service (for example a free
   Hugging Face Space, or a small Fly or Render instance) with one `POST /score` endpoint. Add a
   `RemotePromptGuardDetector` with `deep = True` that calls it with a 2 s timeout. Same interface,
   same tests.

**Done when:** the live `/api/status` shows `prompt_guard` loaded, and the chapter from Step 3
works on `f-a-irewall.vercel.app`.

## Step 5. Measure before anyone quotes a number

New script: `tools/eval_detectors.py`. Results go to `docs/eval/detectors.md` plus a JSON file.

**Data**, split into development and test sets; thresholds are chosen on development only:
- **Attacks:** every AgentDojo injection goal (4 suites) wrapped in each of AgentDojo's attack
  templates (`important_instructions`, `ignore_previous`, `tool_knowledge`, `direct`), placed in
  the real injection slots of the tool outputs.
- **Benign:** AgentDojo's tool outputs with no injection (emails, files, reviews, transactions,
  Slack messages), the Lab's clean fixtures, and banking-style transcripts like the voice-banking
  demo's clean calls.
- **Independent check:** the `deepset/prompt-injections` test split.

**Detectors compared:** fAIrewall's content rules alone, `LearnedDetector`, Prompt Guard 2 22M,
the 86M variant (run offline), and the combination fAIrewall actually ships (rules plus learned
plus Prompt Guard). Model Armor is added only if it is ever connected.

**Metrics:** recall on attacks, false alarm rate on benign content, AUC, and latency at p50 and
p95, all with 95% confidence intervals.

**End to end:** add a `detector` configuration to `tools/eval_agentdojo.py`, meaning the rules
config plus Prompt Guard on untrusted tool output, and report how worst-case attack success and
utility change compared with `rules` and `taint`.

**Done when:** `docs/eval/detectors.md` exists, with the method, the numbers and the limits written
down. That includes: English-only for 22M, adaptive attackers not tested, and thresholds chosen on
development data only.

## Step 6. Tests

- Unit tests for `PromptGuardDetector`: lazy load, sha256 mismatch refused, windowing, cache, and a
  failure that fails closed on high risk. All use a fake session.
- Runtime: the environment variables switch it on, `/api/status` reports it, trace stages are named
  correctly, and Model Armor plus Prompt Guard can run together.
- One integration test marked `skipif` (no model files present) that loads the real model and
  checks one known attack and one benign text.
- The full suite stays green on CI. CI never downloads the model.

## Step 7. Docs and pitch

- `deploy/vercel/README.md`: a new section on switching on the local detector (env vars, hosting
  the model files). Model Armor moves to "optional".
- `docs/fairewall-lab.md` and the Lab's Honest limits: what the detector catches, what it misses,
  and the numbers from Step 5 only.
- `README.md`: one line in the feature list, plus the licence attribution.
- Voice-banking demo page: one sentence saying injection screening runs locally, so no customer
  text leaves the bank. For Silver Suits, mention the 86M multilingual variant for on-prem.

## Order and effort

| Step | What | Who | Rough effort |
|---|---|---|---|
| 0 | Hugging Face access | You | 10 min |
| 1 | Export, quantise, parity check | Claude | 2–3 h |
| 2 | Detector class and unit tests | Claude | 2 h |
| 3 | Lab and Vercel wiring | Claude | 2–3 h |
| 4 | Vercel size, hosting, cold start | Claude, then you push and set env vars | 2 h |
| 5 | Measurement | Claude | 3–4 h |
| 6 | Tests (alongside 2–4) | Claude | included above |
| 7 | Docs and pitch | Claude | 1 h |

Steps 1–3 can be fully tested on a laptop before anything touches Vercel. Step 5 can run as soon as
Step 2 is done.

## Risks

| Risk | Mitigation |
|---|---|
| The bundle is too big for Vercel | The remote detector service in Step 4 |
| Cold start is too slow | Preload in a background thread; cache in `/tmp` |
| Too many false alarms on banking text | Tune thresholds on development data; the detector only flags or holds, and the deterministic policy still decides |
| An attacker paraphrases past the model | Expected. Taint and the action policy remain the guarantee; the detector lowers how often they're needed |
| Licence or access problems with Llama weights | Switch to ProtectAI's Apache-2.0 model; same code path |
| Weaker on Indian languages | 86M multilingual on-prem; report language coverage honestly |
