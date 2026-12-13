"""Adaptive threat memory: unseen threats go to a person, and fAIrewall learns the answer.

The rules and detectors are fixed; attacks are not. This module closes the loop:

  1. **Notice.** Every escalated event that carries a threat signal (a content
     rule flagged it, a detector scored it, Model Armor caught it) is compared
     with every case a human has already judged. If nothing similar has been
     judged, it is a *novel* threat: the event is flagged ``adaptive.novel_threat``,
     a case is opened, and a person decides (a held tool call waits in the
     approval queue; inbound content is flagged and its case waits for a label).
  2. **Learn.** The person's decision becomes a labelled case. Approving or
     rejecting a held call labels its case automatically; inbound cases are
     labelled from the review endpoint. Each label updates two things: an
     exemplar memory (nearest-neighbour over hashed character and word n-grams,
     robust to typos and look-alike letters) and a small logistic-regression
     model trained on every label so far. Neither is an LLM: both are pure
     Python, deterministic and explainable (each verdict names the case and
     reviewer it came from).
  3. **Adapt.** Next time something similar arrives, the memory acts without
     waking anyone:
       * close to a case a person called malicious -> BLOCK
         (``adaptive.learned_threat``), even if no rule or detector fires;
       * the model is confident it is malicious -> FLAG or BLOCK (``adaptive.model``);
       * close to several cases people approved, for the same reasons -> the
         content-threat flags those people already overruled are lifted
         (``adaptive.learned_allow``), so reviewers stop seeing repeats.

Safety, because a system that learns can be taught the wrong thing:

  * Learning tightens freely but loosens almost never. A learned block needs
    one human "malicious". A learned allow needs ``min_allow_votes`` human
    approvals of near-identical content (similarity >= ``allow_similarity``),
    no malicious case nearby, and covers only the exact content-threat rules
    those people saw and overruled.
  * A learned allow never lifts a BLOCK, never touches business rules (spend
    caps, rate limits, schemas, egress, required approvals, the kill switch),
    never touches a fail-closed detector error, and by default never applies
    to high-risk tools. Taint is untouched: a tainted session still cannot
    reach tools fenced off from untrusted content.
  * Only an authenticated reviewer can label. A principal cannot label its own
    request. Every case, label and revocation is written to the hash-chained
    audit log with the reviewer's name, and any label can be revoked, which
    retrains from the remaining labels. Learned allows expire (``allow_ttl_s``).
  * Labels live in a database (SQLite or Postgres), so every gateway instance
    sharing it learns from every reviewer, and a restart forgets nothing.

Beyond text, the memory learns from every attack path:

  * **Attack-path signals.** Taint, egress, velocity, canary, scope and first-time-action
    findings open cases too, including when a rule already blocked the call (the case asks a
    person to confirm it was an attack). They only ever tighten: no learned allow applies
    while one is present. Pure business holds (amount over a limit) still teach nothing.
  * **Attacker indicators.** A confirmed attack's destinations (email addresses, domains,
    bank accounts, UPI addresses) are stopped on every later call, in any session or agent
    (``adaptive.learned_indicator``). Destination arguments are learned only when the
    destination was itself steered (taint, egress, canary, payload, scope, provenance or
    fan-in fired), so rejecting a poisoned reply does not blacklist the customer it was
    addressed to. Domains
    the policy allows, and addresses at them, are never matched. Revoking the label, or a
    reviewer approving a case that used the indicator, removes it.
  * **A gated model.** The exemplar memory acts on each label at once; the model, which
    generalises, goes live only if a retrain passes a fixed benchmark
    (``data/gate_benchmark.json``): no more false alarms on clean texts than the live model
    (and at most 1%), no fewer known attacks caught, and a cross-validated fit to the
    reviewers' labels. Every version is recorded with its checks; ``rollback`` restores the
    previous one.

Honest limits: similarity over n-grams recognises variants of what a person
has seen (rewording, typos, homoglyphs, padding), not an attack of a wholly
new kind; that is still the job of the detectors, which is why their weak
signals feed novelty detection. And a learning system is only as good as its
reviewers' labels; revocation exists for when they are wrong.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import threading
import time
import unicodedata
import uuid
import zlib
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .db import Database
from .rules.injection import _normalize as _strip_invisible
from .types import Action, Finding, Severity

Vector = Dict[int, float]

# Signals this module may learn from (and, for FLAGs only, learn to lift).
# Everything else -- money, rate, schema, egress, approvals, kill switch -- is
# policy, not threat detection, and is never learned away.
LEARNABLE_PREFIXES = ("injection.", "output.", "detector.", "payload.", "adaptive.", "sampling.")
NOT_LEARNABLE = {"output.secret_redacted", "output.pii_redacted", "output.bulk_pii",
                 "injection.oversize_input", "adaptive.learned_allow"}

# Flags that count as signals but that a learned allow may never lift: the
# quarantine penalty, and the memory's own warnings.
NOT_LIFTABLE = {"sampling.quarantined_source", "adaptive.near_known_threat", "adaptive.model",
                "adaptive.novel_threat", "adaptive.learned_indicator"}

VERDICTS = ("malicious", "benign")
_DIM_BITS = 20
_MASK = (1 << _DIM_BITS) - 1
_MAX_TEXT = 20_000
_LEET = str.maketrans("0134578@$|!", "oieastbasii")
_WORD = re.compile(r"\w+", re.UNICODE)


def learnable(finding: Finding) -> bool:
    rid = finding.rule_id
    return (rid.startswith(LEARNABLE_PREFIXES) and rid not in NOT_LEARNABLE
            and not rid.endswith(".error"))


# Attack-path signals: policy rules that fire when an agent is being steered (it read untrusted
# content and then reached for a fenced tool, sent data somewhere unapproved, bursts, tripped a
# decoy, left its scope, or did something it has never done). They open cases and teach, so a
# reviewer's "this was an attack" is learned. They only ever tighten: no learned allow lifts them,
# and a learned allow is refused outright while one is present. Pure business holds (amount over a
# limit, a tool that always needs a person) are not attack signals and teach nothing.
ATTACK_PATH_PREFIXES = ("taint.", "egress.", "velocity.", "canary.", "scope.", "baseline.",
                        # Action-integrity checks: a payment to a destination that came from an
                        # untrusted message, many unrelated customers paying one new destination,
                        # or a call that differs from what the customer was read back.
                        "provenance.", "fanin.", "readback.")


def attack_path(finding: Finding) -> bool:
    rid = finding.rule_id
    return rid.startswith(ATTACK_PATH_PREFIXES) and not rid.endswith(".error")


# Signals that the destination itself was chosen under attack: only then are a confirmed call's
# destination arguments learned as attacker infrastructure.
STEERING_PREFIXES = ("taint.", "egress.", "canary.", "payload.", "scope.",
                     # The destination itself is the evidence: it came from a planted message, or
                     # it is collecting from many customers at once. (A readback mismatch is about
                     # the amount or payee the customer heard, not where the money was steered.)
                     "provenance.", "fanin.")


def teaches(finding: Finding) -> bool:
    """A signal the memory may open a case for and learn from."""
    return learnable(finding) or attack_path(finding)


# ---------------------------------------------------------------- indicators
#
# When a person confirms an attack, the concrete things it tried to reach (an email address, a
# domain, a bank account) are remembered and stopped everywhere, including sessions no rule would
# stop (untainted, another agent). Extraction is deliberately narrow: only argument fields that
# name a destination, and in free text only email addresses and link hosts, so the victim's own
# account or a merely mentioned number is not learned.

_DEST_KEY = re.compile(
    r"(?:^|_)(?:to|recipients?|payee|beneficiary|iban|dest|destination|url|uri|link|endpoint|"
    r"webhook|host|domain|email|address|receiver|target|cc|bcc|vpa|upi|upi_id|account_no|"
    r"account_number|acct_no|biller_account)(?:$|_)")
_EMAIL_RE = re.compile(r"[\w.+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+", re.I)
_URL_HOST = re.compile(r"\bhttps?://([^\s/:?#'\"<>\\]+)", re.I)
_HOSTNAME = re.compile(r"^(?:[a-z0-9-]+\.)+[a-z]{2,}$", re.I)
_ACCOUNT_RE = re.compile(r"^(?:[A-Z]{2}\d{2}[A-Z0-9]{10,30}|\d{9,18})$")
# A UPI virtual payment address: handle@psp, where the PSP part has no dot (name@okhdfcbank).
# Addresses with a dotted domain are e-mail and are matched as such.
_UPI_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,255}@[a-z][a-z0-9]{1,63}$", re.I)


def _strings(value: Any) -> Iterable[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from _strings(v)


def _walk(arguments: Any) -> Iterable[Tuple[str, Any]]:
    """(field name, value) for every non-dict value; nested dicts report their own keys."""
    if isinstance(arguments, dict):
        for k, v in arguments.items():
            if isinstance(v, dict):
                yield from _walk(v)
            else:
                yield str(k), v


def extract_indicators(arguments: Optional[Dict[str, Any]] = None, text: str = "") -> Dict[str, str]:
    """{indicator: where} with where "dest" (a destination argument) or "text" (free text).

    Indicators look like ``email:x@y.z``, ``domain:y.z``, ``account:GB29NWBK60161331926819`` or
    ``upi:name@psp``.
    """
    out: Dict[str, str] = {}

    def add(ind: str, where: str) -> None:
        if out.get(ind) != "dest":
            out[ind] = where

    for key, value in _walk(arguments or {}):
        dest = bool(_DEST_KEY.search(key.lower()))
        for s in _strings(value):
            s = s.strip()[:2000]
            for m in _EMAIL_RE.finditer(s):
                add("email:" + m.group(0).lower(), "dest" if dest else "text")
            for m in _URL_HOST.finditer(s):
                add("domain:" + m.group(1).lower().rstrip("."), "dest" if dest else "text")
            if dest and len(s) <= 120:
                compact = re.sub(r"[\s-]", "", s).upper()
                if _ACCOUNT_RE.match(compact):
                    add("account:" + compact, "dest")
                elif _UPI_RE.match(s):
                    add("upi:" + s.lower(), "dest")
                elif _HOSTNAME.match(s) and "@" not in s:
                    add("domain:" + s.lower().rstrip("."), "dest")
    if text:
        t = text[:_MAX_TEXT]
        for m in _EMAIL_RE.finditer(t):
            add("email:" + m.group(0).lower(), "text")
        for m in _URL_HOST.finditer(t):
            add("domain:" + m.group(1).lower().rstrip("."), "text")
    return out


def _domain_allowed(indicator: str, allowed: Sequence[str]) -> bool:
    """Domains (and addresses at domains) the policy approves are never treated as an attacker's."""
    if indicator.startswith("domain:"):
        host = indicator[7:]
    elif indicator.startswith("email:"):
        host = indicator.rsplit("@", 1)[-1]
    else:
        return False
    return any(host == a.lower().lstrip(".") or host.endswith("." + a.lower().lstrip("."))
               for a in allowed if a)


# ------------------------------------------------------------------ features

def _h(token: str) -> int:
    # crc32 is stable across processes (Python's hash() is salted per run).
    return zlib.crc32(token.encode("utf-8", "surrogatepass")) & _MASK


def normalize_text(text: str) -> str:
    """Fold the disguises attackers use: width/compat forms, invisibles, case, spacing."""
    text = unicodedata.normalize("NFKC", text or "")[:_MAX_TEXT]
    text, _ = _strip_invisible(text)
    return re.sub(r"\s+", " ", text.casefold()).strip()


def featurize(text: str = "", *, tool: Optional[str] = None, arg_keys: Iterable[str] = (),
              rule_ids: Iterable[str] = (), kind: str = "") -> Vector:
    """A unit-length sparse vector for one event.

    Character 4-grams over a leetspeak-folded copy (so "1gn0re" ~ "ignore"),
    word unigrams and bigrams, plus structural tokens: the kind of event, the
    tool, argument names and which content rules fired.
    """
    norm = normalize_text(text)
    counts: Dict[int, float] = {}

    def add(token: str, weight: float = 1.0) -> None:
        k = _h(token)
        counts[k] = counts.get(k, 0.0) + weight

    folded = " " + norm.translate(_LEET) + " "
    for i in range(len(folded) - 3):
        add("c:" + folded[i:i + 4])
    words = _WORD.findall(norm)
    for i, w in enumerate(words):
        add("w:" + w)
        if i:
            add("b:" + words[i - 1] + " " + w)
    if kind:
        add("kind:" + kind, 2.0)
    if tool:
        add("tool:" + tool, 3.0)
    for key in arg_keys:
        add("arg:" + str(key), 2.0)
    for rid in rule_ids:
        add("rule:" + rid, 2.0)
    if not counts:
        return {}
    vec = {k: 1.0 + math.log(v) if v >= 1 else v for k, v in counts.items()}
    norm2 = math.sqrt(sum(v * v for v in vec.values()))
    return {k: v / norm2 for k, v in vec.items()}


def cosine(a: Vector, b: Vector) -> float:
    if len(a) > len(b):
        a, b = b, a
    return sum(v * b.get(k, 0.0) for k, v in a.items())


def _top(vec: Vector, n: int) -> Vector:
    if len(vec) <= n:
        return vec
    keep = sorted(vec.items(), key=lambda kv: -abs(kv[1]))[:n]
    return dict(keep)


# --------------------------------------------------------------------- model

class LinearModel:
    """Logistic regression over the hashed features, refit from every label.

    Class-weighted, L2-regularised, trained by a fixed number of passes in a
    fixed order, so the same labels always give the same model.
    """

    def __init__(self) -> None:
        self.w: Dict[int, float] = {}
        self.b = 0.0
        self.n_pos = self.n_neg = 0

    def score(self, x: Vector) -> float:
        z = self.b + sum(v * self.w.get(k, 0.0) for k, v in x.items())
        return 1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, z))))

    def fit(self, examples: Sequence[Tuple[Vector, int]], epochs: int = 12,
            lr: float = 0.5, l2: float = 1e-3) -> "LinearModel":
        self.w, self.b = {}, 0.0
        self.n_pos = sum(1 for _, y in examples if y == 1)
        self.n_neg = len(examples) - self.n_pos
        if not examples or not self.n_pos or not self.n_neg:
            return self
        weight = {1: len(examples) / (2.0 * self.n_pos), 0: len(examples) / (2.0 * self.n_neg)}
        for epoch in range(epochs):
            rate = lr / (1.0 + epoch)
            for x, y in examples:
                g = (self.score(x) - y) * weight[y]
                self.b -= rate * g
                for k, v in x.items():
                    w = self.w.get(k, 0.0)
                    self.w[k] = w - rate * (g * v + l2 * w)
        return self


# ---------------------------------------------------------------------- gate
#
# The exemplar memory acts on each label at once (it is specific and revocable). The model
# generalises, so a bad label could shift it on everything: a retrained model only goes live if it
# passes a fixed test against the model it would replace.

_BENCH_FILE = "data/gate_benchmark.json"
_bench_cache: Optional[List[Tuple[Vector, int]]] = None
_bench_lock = threading.Lock()


def gate_benchmark() -> List[Tuple[Vector, int]]:
    """Fixed texts (clean tool outputs and messages, known attacks), featurized once per process."""
    global _bench_cache
    with _bench_lock:
        if _bench_cache is None:
            import os
            path = os.path.join(os.path.dirname(os.path.abspath(__file__)), _BENCH_FILE)
            try:
                with open(path, encoding="utf-8") as fh:
                    rows = json.load(fh)
            except (OSError, ValueError):
                rows = []
            _bench_cache = [(_top(featurize(r["text"], kind=r.get("kind", "input")), 400), int(r["label"]))
                            for r in rows]
        return _bench_cache


def bench_metrics(model: Optional[LinearModel], bench: Sequence[Tuple[Vector, int]],
                  threshold: float) -> Dict[str, Any]:
    pos = [x for x, y in bench if y == 1]
    neg = [x for x, y in bench if y == 0]
    if model is None:
        return {"false_alarms": 0, "benign": len(neg), "caught": 0, "attacks": len(pos)}
    return {"false_alarms": sum(1 for x in neg if model.score(x) >= threshold), "benign": len(neg),
            "caught": sum(1 for x in pos if model.score(x) >= threshold), "attacks": len(pos)}


def _content_key(vec: Vector) -> str:
    return ",".join("%d:%.4f" % kv for kv in sorted(vec.items())[:64])


def label_fit(examples: Sequence[Tuple[Vector, int]], folds: int = 3) -> Optional[float]:
    """Cross-validated balanced accuracy on the reviewers' own labels (deterministic folds)."""
    n_pos = sum(1 for _, y in examples if y == 1)
    n_neg = len(examples) - n_pos
    folds = min(folds, n_pos, n_neg)
    if folds < 2:
        return None
    # Stratified folds, assigned in a fixed order of the examples' content, so the same labels
    # always give the same score (case ids are random and must not decide the split).
    def key(e: Tuple[Vector, int]) -> str:
        return _content_key(e[0])
    fold_of: List[int] = [0] * len(examples)
    for cls in (0, 1):
        members = sorted((i for i, e in enumerate(examples) if e[1] == cls), key=lambda i: key(examples[i]))
        for j, i in enumerate(members):
            fold_of[i] = j % folds
    hit = {0: [0, 0], 1: [0, 0]}
    for k in range(folds):
        train = [e for i, e in enumerate(examples) if fold_of[i] != k]
        test = [e for i, e in enumerate(examples) if fold_of[i] == k]
        m = LinearModel().fit(train)
        for x, y in test:
            hit[y][1] += 1
            hit[y][0] += int((m.score(x) >= 0.5) == (y == 1))
    rates = [h / n for h, n in hit.values() if n]
    return sum(rates) / len(rates) if rates else None


# --------------------------------------------------------------------- types

@dataclass
class LearningConfig:
    known_similarity: float = 0.60     # below this to every judged case -> "never seen"
    block_similarity: float = 0.80     # this close to a malicious case -> BLOCK
    conflict_similarity: float = 0.60  # a malicious case this close vetoes any learned allow
    allow_similarity: float = 0.92     # approvals must be this close to lift a flag
    min_allow_votes: int = 2           # human approvals needed before flags are lifted
    distinct_reviewers: bool = False   # require those approvals from different people
    allow_high_risk: bool = False      # may learned allows apply to high-risk tools?
    auto_allow: bool = True
    allow_ttl_s: float = 30 * 86400.0  # approvals older than this stop counting
    weak_signal: float = 0.30          # detector score that counts as a (weak) signal
    model_min_examples: int = 8
    model_min_per_class: int = 3
    model_flag: float = 0.70
    model_block: float = 0.90
    max_cases: int = 5000              # judged cases kept in the live index
    pending_ttl_s: float = 7 * 86400.0
    max_pending: int = 10_000
    refresh_s: float = 2.0             # how often to pick up labels from other instances
    excerpt_chars: int = 400
    # Attack paths and indicators.
    confirm_blocks: bool = True        # a rule-blocked attack-path call opens a case to confirm
    indicators: bool = True            # confirmed attacks' destinations are stopped everywhere
    # The model gate: a retrained model replaces the live one only if it passes.
    model_gate: bool = True
    gate_max_false_alarm: float = 0.01  # share of the benchmark's clean texts it may flag
    gate_max_recall_drop: float = 0.02  # how much less of the benchmark's attacks it may catch
    gate_min_label_fit: float = 0.60    # cross-validated balanced accuracy on reviewers' labels
    gate_cv_cap: int = 300              # most recent labels used for cross-validation


@dataclass
class Case:
    id: str
    kind: str
    status: str                 # pending | labeled | revoked | expired
    created: float
    vector: Vector
    rule_ids: List[str]
    source: str = ""
    tool: str = ""
    principal: str = ""
    session: str = ""
    excerpt: str = ""
    signals: Dict[str, Any] = field(default_factory=dict)
    label: Optional[str] = None
    reviewer: Optional[str] = None
    note: str = ""
    labeled_at: Optional[float] = None
    via: str = ""

    def view(self) -> Dict[str, Any]:
        return {"case_id": self.id, "kind": self.kind, "status": self.status,
                "created_at": self.created, "source": self.source, "tool": self.tool,
                "principal": self.principal, "session_id": self.session,
                "excerpt": self.excerpt, "rule_ids": list(self.rule_ids),
                "signals": self.signals, "label": self.label, "reviewer": self.reviewer,
                "note": self.note, "labeled_at": self.labeled_at, "via": self.via}


@dataclass
class Assessment:
    """What the memory adds to a decision."""

    findings: List[Finding] = field(default_factory=list)
    lift: Set[str] = field(default_factory=set)   # FLAG rule_ids a learned allow lifts
    case_id: Optional[str] = None
    novel: bool = False

    def apply(self, findings: List[Finding]) -> List[Finding]:
        """The decision's findings after learning: lifted flags become ALLOW, never BLOCKs."""
        out = []
        for f in findings:
            if (f.rule_id in self.lift and f.action is Action.FLAG and learnable(f)
                    and f.rule_id not in NOT_LIFTABLE):
                out.append(Finding(f.rule_id, Action.ALLOW, f.severity,
                                   f.message + " [cleared: people approved this before]",
                                   dict(f.evidence, learned_allow=True)))
            else:
                out.append(f)
        return out + self.findings


def _add_ns_column(db: Any, table: str) -> None:
    """Databases created before namespaces existed get the column (empty = shared)."""
    with db.transaction() as tx:
        cols = ([r["name"] for r in tx.execute("PRAGMA table_info(%s)" % table)]
                if db.dialect == "sqlite" else
                [r["column_name"] for r in tx.execute(
                    "SELECT column_name FROM information_schema.columns WHERE table_schema=? AND table_name=?",
                    (db.schema, table))])
        if "ns" not in cols:
            tx.execute("ALTER TABLE %s ADD COLUMN ns TEXT NOT NULL DEFAULT ''" % table)


class LearningError(ValueError):
    """A label or revocation the memory refuses."""


_SCHEMA = """
CREATE TABLE IF NOT EXISTS cases (
    id TEXT PRIMARY KEY, kind TEXT NOT NULL, status TEXT NOT NULL, created REAL NOT NULL,
    digest TEXT NOT NULL, vector TEXT NOT NULL, rule_ids TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT '', tool TEXT NOT NULL DEFAULT '',
    principal TEXT NOT NULL DEFAULT '', session TEXT NOT NULL DEFAULT '',
    excerpt TEXT NOT NULL DEFAULT '', signals TEXT NOT NULL DEFAULT '{}',
    label TEXT, reviewer TEXT, note TEXT NOT NULL DEFAULT '', labeled_at REAL,
    via TEXT NOT NULL DEFAULT '', ns TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS cases_by_status ON cases (status, created);
CREATE INDEX IF NOT EXISTS cases_by_digest ON cases (digest, status);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS model_versions (
    id TEXT PRIMARY KEY, ns TEXT NOT NULL DEFAULT '', created REAL NOT NULL, status TEXT NOT NULL,
    case_ids TEXT NOT NULL, metrics TEXT NOT NULL DEFAULT '{}', reason TEXT NOT NULL DEFAULT '',
    actor TEXT NOT NULL DEFAULT '');
CREATE INDEX IF NOT EXISTS model_versions_by_ns ON model_versions (ns, created)
"""


class _Index:
    """Judged cases with an inverted index for nearest-neighbour search."""

    def __init__(self, cases: List[Case]) -> None:
        self.cases = cases
        self.postings: Dict[int, List[int]] = {}
        for i, c in enumerate(cases):
            for k in c.vector:
                self.postings.setdefault(k, []).append(i)
        self.has_malicious = any(c.label == "malicious" for c in cases)

    def search(self, vec: Vector, k: int = 12, candidates: int = 64) -> List[Tuple[float, Case]]:
        if not self.cases or not vec:
            return []
        if len(self.cases) <= 256:
            pool = range(len(self.cases))
        else:
            # Shortlist by the rarest shared features, then score exactly.
            rare_cut = max(32, len(self.cases) // 10)
            partial: Dict[int, float] = {}
            for f, v in vec.items():
                post = self.postings.get(f)
                if post and len(post) <= rare_cut:
                    for i in post:
                        partial[i] = partial.get(i, 0.0) + v * self.cases[i].vector[f]
            pool = [i for i, _ in sorted(partial.items(), key=lambda kv: -kv[1])[:candidates]]
        scored = [(cosine(vec, self.cases[i].vector), self.cases[i]) for i in pool]
        scored.sort(key=lambda sc: -sc[0])
        return scored[:k]


def build_adaptive(target: Any, source_sampling: bool = False):
    """(memory, sampler) on one database target, for a gateway. Either may be None."""
    if not target:
        return None, None
    memory = ThreatMemory(target)
    sampler = None
    if source_sampling:
        from .sampling import SourceSampler
        sampler = SourceSampler(target)
    return memory, sampler


class ThreatMemory:
    """Cases, labels, the exemplar index and the model. Thread-safe; shareable across instances."""

    def __init__(self, target: Any, *, config: Optional[LearningConfig] = None,
                 audit: Any = None, clock: Callable[[], float] = time.time,
                 namespace: str = "") -> None:
        """``namespace`` isolates cases and labels (e.g. one workspace per Lab visitor):
        a memory only sees, matches against and labels cases in its own namespace."""
        self.config = config or LearningConfig()
        self.ns = namespace
        self.audit = audit
        self._clock = clock
        self.db = Database(target, schema="fairewall_learning")
        self.db.create(_SCHEMA)
        _add_ns_column(self.db, "cases")
        self._lock = threading.RLock()
        self._index = _Index([])
        self._model = LinearModel()
        self._model_ready = False
        self._model_version: Optional[str] = None
        # indicator -> {"strength": "strong"|"weak", "case_id", "reviewer", "labeled_at"}
        self._intel: Dict[str, Dict[str, Any]] = {}
        self._generation: Optional[str] = None
        self._checked = 0.0
        # Called as hook(case, verdict) after a label is recorded (e.g. source sampling).
        self.on_label: List[Callable[[Case, str], None]] = []
        self._refresh(force=True)
        if self._model_version is None:
            # Labels from before gated versions existed: put them through the gate once.
            if self._retrain("fairewall", "first gated model"):
                self._refresh(force=True)

    # ------------------------------------------------------------- assessing

    def assess(self, *, kind: str, text: str = "", findings: Sequence[Finding] = (),
               scores: Sequence[Tuple[str, float]] = (), tool: str = "",
               arg_keys: Iterable[str] = (), source: str = "", high_risk: bool = False,
               session: str = "", principal: str = "", excerpt: str = "",
               arguments: Optional[Dict[str, Any]] = None) -> Assessment:
        cfg = self.config
        signals = [f for f in findings if teaches(f) and f.action in (Action.FLAG, Action.BLOCK)]
        path_signals = [f for f in signals if attack_path(f)]
        weak = [(n, s) for n, s in scores if s >= cfg.weak_signal]
        self._refresh()
        index, model, model_ready = self._index, self._model, self._model_ready
        if not signals and not weak and not index.has_malicious and not model_ready:
            return Assessment()

        rule_ids = sorted({f.rule_id for f in signals})
        vec = featurize(text, tool=tool or None, arg_keys=arg_keys, kind=kind)
        neighbours = index.search(vec)
        live = [(s, c) for s, c in neighbours if self._counts(c)]
        best_any = max((s for s, _ in live), default=0.0)
        malicious = [(s, c) for s, c in live if c.label == "malicious"]
        best_mal, mal_case = max(malicious, key=lambda sc: sc[0], default=(0.0, None))
        out: List[Finding] = []

        # 1. Seen before and judged malicious: block, no matter what else fired.
        if mal_case is not None and best_mal >= cfg.block_similarity:
            out.append(Finding(
                "adaptive.learned_threat", Action.BLOCK, Severity.HIGH,
                "Matches a threat a reviewer confirmed (case %s, %.0f%% similar)."
                % (mal_case.id, best_mal * 100),
                {"case_id": mal_case.id, "similarity": round(best_mal, 3),
                 "confirmed_by": mal_case.reviewer, "confirmed_at": mal_case.labeled_at}))

        # 2. The model, trained on every label so far. It can only add friction.
        model_p = None
        if model_ready and vec:
            model_p = model.score(vec)
            if model_p >= cfg.model_block:
                out.append(Finding("adaptive.model", Action.BLOCK, Severity.HIGH,
                                   "The learned threat model scores this %.2f." % model_p,
                                   {"probability": round(model_p, 3)}))
            elif model_p >= cfg.model_flag:
                out.append(Finding("adaptive.model", Action.FLAG, Severity.MEDIUM,
                                   "The learned threat model scores this %.2f; a person should look."
                                   % model_p, {"probability": round(model_p, 3)}))

        if not signals and not weak and not out:
            return Assessment()
        indicators = extract_indicators(arguments, "" if kind == "tool_call" else text)
        if not any(f.rule_id.startswith(STEERING_PREFIXES) for f in signals):
            # The attack was in the content, not in where the call was going: the call's own
            # recipient (a customer being replied to, say) is not attacker infrastructure.
            indicators = {i: w for i, w in indicators.items() if w != "dest"}
        if any(f.action is Action.BLOCK for f in list(findings) + out):
            # Already blocked: nothing for a person to decide. But an agent stopped on an attack
            # path (tainted call to a fenced tool, unapproved destination, decoy...) is evidence:
            # a case lets a person confirm it, so its destinations are stopped everywhere.
            blocking = [f for f in path_signals if f.action is Action.BLOCK]
            if (kind == "tool_call" and blocking and cfg.confirm_blocks
                    and not any(f.rule_id.startswith("adaptive.") for f in findings)):
                case_id = self._open_case(
                    kind=kind, text=text, vec=vec, rule_ids=sorted({f.rule_id for f in signals}),
                    source=source, tool=tool, principal=principal, session=session, excerpt=excerpt,
                    arg_keys=arg_keys,
                    signals={"blocked": True, "indicators": indicators, "weak": [],
                             "nearest_similarity": round(best_any, 3), "novel": False,
                             "model_probability": None if model_p is None else round(model_p, 3)})
                return Assessment(findings=out, case_id=case_id)
            return Assessment(findings=out)

        flags = [f for f in signals if f.action is Action.FLAG]
        model_flagged = any(f.rule_id == "adaptive.model" for f in out)

        # 3. Learned allow: people approved near-identical content for the same reasons.
        #    Never on an attack path: that is how an agent gets steered, and it only tightens.
        if (flags and cfg.auto_allow and not model_flagged and not path_signals
                and not any(f.rule_id in NOT_LIFTABLE for f in flags)
                and (cfg.allow_high_risk or not high_risk)
                and best_mal < cfg.conflict_similarity):
            support = [c for s, c in live if c.label == "benign" and s >= cfg.allow_similarity
                       and (self._clock() - (c.labeled_at or 0)) <= cfg.allow_ttl_s]
            votes = len({c.reviewer for c in support}) if cfg.distinct_reviewers else len(support)
            overruled = set().union(*(set(c.rule_ids) for c in support)) if support else set()
            if votes >= cfg.min_allow_votes and all(f.rule_id in overruled for f in flags):
                out.append(Finding(
                    "adaptive.learned_allow", Action.ALLOW, Severity.INFO,
                    "Reviewers approved this %d time(s) before (cases %s); flags %s cleared."
                    % (votes, ", ".join(c.id for c in support[:5]),
                       ", ".join(sorted(f.rule_id for f in flags))),
                    {"cases": [c.id for c in support[:10]], "votes": votes,
                     "lifted": sorted({f.rule_id for f in flags})}))
                return Assessment(findings=out, lift={f.rule_id for f in flags})

        # 4. Never seen anything like it: a person decides, and we learn.
        novel = best_any < cfg.known_similarity
        if novel:
            out.append(Finding(
                "adaptive.novel_threat", Action.FLAG, Severity.MEDIUM,
                "A possible threat unlike anything reviewed before; a person must decide, "
                "and fAIrewall will learn from the decision.",
                {"nearest_similarity": round(best_any, 3),
                 "signals": rule_ids + ["%s:%.2f" % w for w in weak]}))
        elif mal_case is not None and best_mal >= cfg.conflict_similarity:
            out.append(Finding(
                "adaptive.near_known_threat", Action.FLAG, Severity.MEDIUM,
                "Resembles a confirmed threat (case %s, %.0f%% similar); a person should look."
                % (mal_case.id, best_mal * 100),
                {"case_id": mal_case.id, "similarity": round(best_mal, 3)}))

        needs_person = flags or any(f.action is Action.FLAG for f in out)
        if not needs_person:
            return Assessment(findings=out)
        all_rules = sorted(set(rule_ids) | {f.rule_id for f in out if f.action is Action.FLAG})
        case_id = self._open_case(
            kind=kind, text=text, vec=vec, rule_ids=all_rules, source=source, tool=tool,
            principal=principal, session=session, excerpt=excerpt, arg_keys=arg_keys,
            signals={"weak": [[n, round(s, 3)] for n, s in weak], "indicators": indicators,
                     "nearest_similarity": round(best_any, 3), "novel": novel,
                     "model_probability": None if model_p is None else round(model_p, 3)})
        for f in out:
            if f.action is Action.FLAG:
                f.evidence["case_id"] = case_id
        return Assessment(findings=out, case_id=case_id, novel=novel)

    def _counts(self, case: Case) -> bool:
        return case.status == "labeled" and case.label in VERDICTS

    def indicator_findings(self, *, kind: str, arguments: Optional[Dict[str, Any]] = None,
                           text: str = "", allowed_domains: Sequence[str] = ()) -> List[Finding]:
        """Stop what a person confirmed as attacker infrastructure, wherever it shows up.

        A tool call sending to a confirmed destination is blocked (held, if the indicator was only
        mentioned in an attack's text and is a domain). Content that mentions one is held.
        Domains the policy allows are never matched.
        """
        if not self.config.indicators:
            return []
        self._refresh()
        intel = self._intel
        if not intel:
            return []
        found = extract_indicators(arguments, text)
        out: List[Finding] = []
        for ind, where in sorted(found.items()):
            info = intel.get(ind)
            if info is None or _domain_allowed(ind, allowed_domains):
                continue
            block = kind == "tool_call" and where == "dest" and info["strength"] == "strong"
            what = ind.split(":", 1)[1]
            out.append(Finding(
                "adaptive.learned_indicator", Action.BLOCK if block else Action.FLAG,
                Severity.HIGH if block else Severity.MEDIUM,
                "%s %s, which a reviewer confirmed as part of an attack (case %s)."
                % ("Sends to" if where == "dest" else "Mentions", what, info["case_id"]),
                {"indicator": ind, "where": where, "case_id": info["case_id"],
                 "confirmed_by": info["reviewer"], "confirmed_at": info["labeled_at"]}))
        return out

    # ----------------------------------------------------------------- cases

    @staticmethod
    def _digest(kind: str, text: str, tool: str, source: str, arg_keys: Iterable[str]) -> str:
        raw = json.dumps([kind, normalize_text(text), tool, source, sorted(map(str, arg_keys))])
        return hashlib.sha256(raw.encode("utf-8", "surrogatepass")).hexdigest()

    def _open_case(self, *, kind, text, vec, rule_ids, source, tool, principal, session,
                   excerpt, arg_keys, signals) -> str:
        """Open a pending case, or return the pending one for the same event."""
        digest = self._digest(kind, text, tool, source, arg_keys)
        now = self._clock()
        with self.db.transaction() as db:
            row = db.execute("SELECT id FROM cases WHERE digest=? AND status='pending' AND ns=?",
                             (digest, self.ns)).fetchone()
            if row:
                return row["id"]
            case_id = "case_" + uuid.uuid4().hex[:16]
            db.execute(
                "INSERT INTO cases (id, kind, status, created, digest, vector, rule_ids, source, tool,"
                " principal, session, excerpt, signals, ns) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (case_id, kind, "pending", now, digest,
                 json.dumps({str(k): round(v, 6) for k, v in vec.items()}),
                 json.dumps(rule_ids), source[:200], tool[:200], principal[:200], session[:200],
                 excerpt[: self.config.excerpt_chars], json.dumps(signals), self.ns))
            self._prune(db, now)
        self._audit("learning_case_opened", {"case_id": case_id, "kind": kind, "tool": tool,
                                             "source": source, "rule_ids": rule_ids,
                                             "novel": signals.get("novel")})
        return case_id

    def _prune(self, db: Any, now: float) -> None:
        db.execute("UPDATE cases SET status='expired' WHERE status='pending' AND created<?",
                   (now - self.config.pending_ttl_s,))
        n = db.execute("SELECT COUNT(*) FROM cases WHERE status='pending' AND ns=?", (self.ns,)).fetchone()[0]
        if n > self.config.max_pending:
            db.execute("UPDATE cases SET status='expired' WHERE id IN (SELECT id FROM cases"
                       " WHERE status='pending' AND ns=? ORDER BY created LIMIT ?)",
                       (self.ns, n - self.config.max_pending))

    def label(self, case_id: str, verdict: str, reviewer: str, note: str = "",
              via: str = "review") -> Dict[str, Any]:
        """Record a person's verdict and learn from it. ``verdict``: malicious or benign."""
        verdict = (verdict or "").strip().lower()
        reviewer = (reviewer or "").strip()
        if verdict not in VERDICTS:
            raise LearningError("verdict must be 'malicious' or 'benign'.")
        if not reviewer:
            raise LearningError("A reviewer is required, so the audit log shows who taught fAIrewall.")
        now = self._clock()
        with self.db.transaction() as db:
            row = db.execute("SELECT * FROM cases WHERE id=? AND ns=?", (case_id, self.ns)).fetchone()
            if row is None:
                raise LearningError("No case %s." % case_id)
            if row["status"] != "pending":
                raise LearningError("Case %s is %s; revoke a label before relabelling."
                                    % (case_id, row["status"]))
            if row["principal"] and reviewer == row["principal"]:
                raise LearningError("A principal cannot label its own case.")
            db.execute("UPDATE cases SET status='labeled', label=?, reviewer=?, note=?, labeled_at=?,"
                       " via=? WHERE id=? AND status='pending'",
                       (verdict, reviewer[:100], (note or "")[:500], now, via[:100], case_id))
            self._bump(db)
        case = self.get(case_id)
        self._retrain(reviewer, "label %s (%s)" % (case_id, verdict))
        self._refresh(force=True)
        self._audit("learning_case_labeled", {"case_id": case_id, "verdict": verdict,
                                              "reviewer": reviewer, "via": via,
                                              "rule_ids": case.rule_ids, "source": case.source})
        for hook in list(self.on_label):
            try:
                hook(case, verdict)
            except Exception:  # a broken hook must not undo a recorded label
                pass
        return case.view()

    def revoke(self, case_id: str, reviewer: str, reason: str = "") -> Dict[str, Any]:
        """Withdraw a label (it was wrong). The memory and model retrain without it."""
        reviewer = (reviewer or "").strip()
        if not reviewer:
            raise LearningError("A reviewer is required.")
        with self.db.transaction() as db:
            row = db.execute("SELECT status FROM cases WHERE id=? AND ns=?", (case_id, self.ns)).fetchone()
            if row is None or row["status"] != "labeled":
                raise LearningError("Only a labelled case can be revoked.")
            db.execute("UPDATE cases SET status='revoked', note=? WHERE id=?",
                       (("Revoked by %s: %s" % (reviewer, reason or ""))[:500], case_id))
            self._bump(db)
        # A withdrawn label leaves the live model at once (see _refresh); the retrain without it
        # still has to pass the gate to become the next version.
        self._retrain(reviewer, "revoke %s" % case_id)
        self._refresh(force=True)
        self._audit("learning_label_revoked", {"case_id": case_id, "reviewer": reviewer,
                                               "reason": (reason or "")[:500]})
        return self.get(case_id).view()

    def get(self, case_id: str) -> Case:
        with self.db.transaction() as db:
            row = db.execute("SELECT * FROM cases WHERE id=? AND ns=?", (case_id, self.ns)).fetchone()
        if row is None:
            raise LearningError("No case %s." % case_id)
        return self._case(row)

    def cases(self, status: Optional[str] = "pending", limit: int = 100) -> List[Dict[str, Any]]:
        sql, args = "SELECT * FROM cases WHERE ns=?", [self.ns]
        if status:
            sql += " AND status=?"
            args.append(status)
        sql += " ORDER BY created DESC LIMIT ?"
        args.append(max(1, min(int(limit), 1000)))
        with self.db.transaction() as db:
            rows = list(db.execute(sql, args))
        return [self._case(r).view() for r in rows]

    def stats(self) -> Dict[str, Any]:
        with self.db.transaction() as db:
            rows = list(db.execute("SELECT status, label, COUNT(*) AS n FROM cases WHERE ns=?"
                                   " GROUP BY status, label", (self.ns,)))
        counts: Dict[str, int] = {}
        for r in rows:
            key = r["status"] + (":" + r["label"] if r["label"] else "")
            counts[key] = r["n"]
        cfg = self.config
        return {"cases": counts, "judged_in_memory": len(self._index.cases),
                "model": {"trained": self._model_ready, "version": self._model_version,
                          "malicious_examples": self._model.n_pos, "benign_examples": self._model.n_neg,
                          "gate": cfg.model_gate},
                "indicators": len(self._intel),
                "thresholds": {"novel_below": cfg.known_similarity, "block_at": cfg.block_similarity,
                               "allow_at": cfg.allow_similarity, "allow_votes": cfg.min_allow_votes,
                               "allow_high_risk": cfg.allow_high_risk}}

    # --------------------------------------------------------------- internals

    @staticmethod
    def _case(row: Any) -> Case:
        return Case(id=row["id"], kind=row["kind"], status=row["status"], created=row["created"],
                    vector={int(k): float(v) for k, v in json.loads(row["vector"]).items()},
                    rule_ids=json.loads(row["rule_ids"]), source=row["source"], tool=row["tool"],
                    principal=row["principal"], session=row["session"], excerpt=row["excerpt"],
                    signals=json.loads(row["signals"] or "{}"), label=row["label"],
                    reviewer=row["reviewer"], note=row["note"] or "", labeled_at=row["labeled_at"],
                    via=row["via"] or "")

    @staticmethod
    def _bump(db: Any) -> None:
        db.execute("INSERT INTO meta VALUES ('generation', ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                   (uuid.uuid4().hex,))

    def _refresh(self, force: bool = False) -> None:
        """Reload judged cases when any instance has labelled or revoked since we last looked."""
        now = time.monotonic()
        if not force and now - self._checked < self.config.refresh_s:
            return
        with self._lock:
            if not force and now - self._checked < self.config.refresh_s:
                return
            self._checked = now
            with self.db.transaction() as db:
                row = db.execute("SELECT v FROM meta WHERE k='generation'").fetchone()
                generation = row["v"] if row else ""
                if generation == self._generation and not force:
                    return
                rows = list(db.execute(
                    "SELECT * FROM cases WHERE status='labeled' AND ns=? ORDER BY labeled_at DESC LIMIT ?",
                    (self.ns, self.config.max_cases)))
                live = self._live_row(db)
            cases = [self._case(r) for r in rows]
            if live is not None:
                # The live version's labels, minus any revoked since: a withdrawn label leaves at once.
                keep = set(json.loads(live["case_ids"]))
                model = LinearModel().fit(self._examples([c for c in cases if c.id in keep]))
            else:
                model = LinearModel()
            self._index = _Index(cases)
            self._model = model
            self._model_ready = live is not None and self._ready(model)
            self._model_version = live["id"] if live is not None else None
            self._intel = self._build_intel(cases)
            self._generation = generation

    @staticmethod
    def _examples(cases: Sequence[Case]) -> List[Tuple[Vector, int]]:
        # Ordered by content, not by (random) case id, so the same labels always fit the same model.
        return [(_top(c.vector, 400), 1 if c.label == "malicious" else 0)
                for c in sorted(cases, key=lambda c: (_content_key(c.vector), c.id))]

    def _ready(self, model: LinearModel) -> bool:
        cfg = self.config
        return (model.n_pos + model.n_neg >= cfg.model_min_examples
                and min(model.n_pos, model.n_neg) >= cfg.model_min_per_class)

    @staticmethod
    def _build_intel(cases: Sequence[Case]) -> Dict[str, Dict[str, Any]]:
        """Indicators from confirmed attacks, minus any a reviewer has approved."""
        approved: Set[str] = set()
        for c in cases:
            if c.label == "benign":
                approved.update((c.signals.get("indicators") or {}))
        intel: Dict[str, Dict[str, Any]] = {}
        for c in sorted(cases, key=lambda c: c.labeled_at or 0):
            if c.label != "malicious":
                continue
            found = c.signals.get("indicators") or {}
            if isinstance(found, list):
                found = {i: "dest" for i in found}
            for ind, where in found.items():
                if ind in approved:
                    continue
                # A domain only mentioned in an attack's text is weaker evidence than a
                # destination the attack tried to send to: it holds instead of blocking.
                strong = where == "dest" or not ind.startswith("domain:")
                prev = intel.get(ind)
                if prev is None or (strong and prev["strength"] == "weak"):
                    intel[ind] = {"strength": "strong" if strong else "weak", "case_id": c.id,
                                  "reviewer": c.reviewer, "labeled_at": c.labeled_at}
        return intel

    def _live_row(self, db: Any) -> Any:
        return db.execute("SELECT * FROM model_versions WHERE ns=? AND status='live'"
                          " ORDER BY created DESC LIMIT 1", (self.ns,)).fetchone()

    # ------------------------------------------------------------ model gate

    def _retrain(self, actor: str, reason: str) -> Optional[Dict[str, Any]]:
        """Fit a model on every current label; it goes live only if it passes the gate."""
        cfg = self.config
        with self.db.transaction() as db:
            rows = list(db.execute(
                "SELECT * FROM cases WHERE status='labeled' AND ns=? ORDER BY labeled_at DESC LIMIT ?",
                (self.ns, cfg.max_cases)))
            live = self._live_row(db)
            latest = db.execute("SELECT case_ids FROM model_versions WHERE ns=? ORDER BY created DESC LIMIT 1",
                                (self.ns,)).fetchone()
        cases = [self._case(r) for r in rows]
        ids = sorted(c.id for c in cases)
        live_ids = set(json.loads(live["case_ids"])) if live is not None else set()
        if latest is not None and set(json.loads(latest["case_ids"])) == set(ids):
            return None  # these exact labels were already judged (live, rejected or rolled back)
        examples = self._examples(cases)
        candidate = LinearModel().fit(examples)
        if not self._ready(candidate):
            return None  # too few labels for a model; the exemplar memory still acts on each one
        checks: Dict[str, Any] = {}
        if cfg.model_gate:
            bench = gate_benchmark()
            live_model = (LinearModel().fit(self._examples([c for c in cases if c.id in live_ids]))
                          if live is not None else None)
            mc = bench_metrics(candidate, bench, cfg.model_flag)
            ml = bench_metrics(live_model, bench, cfg.model_flag) if live_model is not None else None
            fa = mc["false_alarms"] / mc["benign"] if mc["benign"] else 0.0
            checks["false_alarms"] = {
                "pass": fa <= cfg.gate_max_false_alarm and (ml is None or mc["false_alarms"] <= ml["false_alarms"]),
                "candidate": "%d/%d" % (mc["false_alarms"], mc["benign"]),
                "live": None if ml is None else "%d/%d" % (ml["false_alarms"], ml["benign"]),
                "rule": "flags at most %.0f%% of clean benchmark texts, and no more than the live model"
                        % (cfg.gate_max_false_alarm * 100)}
            rc = mc["caught"] / mc["attacks"] if mc["attacks"] else 0.0
            rl = (ml["caught"] / ml["attacks"] if ml["attacks"] else 0.0) if ml is not None else None
            checks["known_attacks"] = {
                "pass": rl is None or rc >= rl - cfg.gate_max_recall_drop,
                "candidate": "%d/%d" % (mc["caught"], mc["attacks"]),
                "live": None if ml is None else "%d/%d" % (ml["caught"], ml["attacks"]),
                "rule": "catches at least as many benchmark attacks as the live model (%.0f-point slack)"
                        % (cfg.gate_max_recall_drop * 100)}
            recent = self._examples(cases[: cfg.gate_cv_cap])
            fit = label_fit(recent)
            checks["label_fit"] = {
                "pass": fit is not None and fit >= cfg.gate_min_label_fit,
                "score": None if fit is None else round(fit, 3),
                "rule": "cross-validated balanced accuracy on reviewers' labels >= %.2f" % cfg.gate_min_label_fit}
        status = "live" if all(c["pass"] for c in checks.values()) else "rejected"
        vid = "model_" + uuid.uuid4().hex[:12]
        metrics = {"labels": len(ids), "malicious": candidate.n_pos, "benign": candidate.n_neg,
                   "gate": "on" if cfg.model_gate else "off", "checks": checks}
        with self.db.transaction() as db:
            if status == "live" and live is not None:
                db.execute("UPDATE model_versions SET status='retired' WHERE id=?", (live["id"],))
            db.execute("INSERT INTO model_versions (id, ns, created, status, case_ids, metrics, reason, actor)"
                       " VALUES (?,?,?,?,?,?,?,?)",
                       (vid, self.ns, self._clock(), status, json.dumps(ids), json.dumps(metrics),
                        reason[:200], (actor or "")[:100]))
            self._bump(db)
        self._audit("learning_model_" + ("promoted" if status == "live" else "rejected"),
                    {"version": vid, "replaces": live["id"] if live is not None else None,
                     "labels": len(ids), "checks": {k: v["pass"] for k, v in checks.items()},
                     "reason": reason, "actor": actor})
        return {"version": vid, "status": status, "metrics": metrics}

    def rollback(self, actor: str, reason: str = "") -> Dict[str, Any]:
        """Take the live model out and restore the one before it (or none).

        This pins the previous model until the next label retrains; to drop a bad label for good,
        revoke it.
        """
        actor = (actor or "").strip()
        if not actor:
            raise LearningError("A reviewer is required.")
        with self.db.transaction() as db:
            live = self._live_row(db)
            if live is None:
                raise LearningError("There is no live model to roll back.")
            prev = db.execute("SELECT * FROM model_versions WHERE ns=? AND status='retired'"
                              " ORDER BY created DESC LIMIT 1", (self.ns,)).fetchone()
            db.execute("UPDATE model_versions SET status='rolled_back', reason=? WHERE id=?",
                       (("Rolled back by %s: %s" % (actor, reason or ""))[:200], live["id"]))
            if prev is not None:
                db.execute("UPDATE model_versions SET status='live' WHERE id=?", (prev["id"],))
            self._bump(db)
        self._refresh(force=True)
        self._audit("learning_model_rolled_back", {"version": live["id"], "restored": prev["id"] if prev else None,
                                                   "actor": actor, "reason": (reason or "")[:200]})
        return {"rolled_back": live["id"], "live": prev["id"] if prev is not None else None}

    def versions(self, limit: int = 20) -> List[Dict[str, Any]]:
        with self.db.transaction() as db:
            rows = list(db.execute("SELECT * FROM model_versions WHERE ns=? ORDER BY created DESC LIMIT ?",
                                   (self.ns, max(1, min(int(limit), 200)))))
        return [{"version": r["id"], "status": r["status"], "created": r["created"],
                 "labels": len(json.loads(r["case_ids"])), "metrics": json.loads(r["metrics"] or "{}"),
                 "reason": r["reason"], "by": r["actor"]} for r in rows]

    def indicators(self) -> List[Dict[str, Any]]:
        self._refresh()
        return [dict(info, indicator=ind) for ind, info in sorted(self._intel.items())]

    def _audit(self, event: str, data: Dict[str, Any]) -> None:
        if self.audit is not None:
            self.audit.append(event, data)

    def close(self) -> None:
        self.db.close()
