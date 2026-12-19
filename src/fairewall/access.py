"""Named, scoped keys for the gateway, and the record of what each one did.

The gateway has two built-in keys: the agent key (inspect, commit) and the reviewer key (approvals,
learning cases, receipts...). Both are all-or-nothing and anonymous. That is fine for the bank's own
staff. It is not fine when the bank wants to let someone else in, for example the agent vendor's
support team reading held cases: the bank should decide exactly what that key can do, and see
every request it made.

This module adds:

  * **Named keys with scopes.** Each key belongs to an identity (``vendor:acme-support``) and
    carries a set of scopes (``learning:read``, ``receipts:read``...). A key can expire. Keys are
    stored only as SHA-256 hashes, in a JSON file the bank controls (``FAIREWALL_ACCESS_KEYS``).
  * **The legacy keys, unchanged.** The agent key and the reviewer key resolve to the built-in
    identities ``agent`` and ``reviewer`` with the scopes they had before this module existed (the
    reviewer key also gains ``audit:read`` and ``policy:read``, which it lacked).

The gateway (``fairewall.proxy.app``) writes an ``access`` record to the audit log for every call a
named key makes outside the agent's hot path (inspect and commit are already logged as decisions),
and an ``access_denied`` record when it is refused. Those records are in the same hash chain as the
decisions, so a named key cannot read without leaving a trace and cannot remove the trace. If the
record cannot be written, the request is refused.

Responses to a named key without the ``pii:unmasked`` scope are passed through :func:`mask_view`:
account numbers, VPAs, phone numbers, emails, Aadhaar, PAN, cards and customer names are masked.
Only the copy sent back is masked; the stored records and their hashes are untouched.

A key file looks like this; make one entry with :func:`new_key`::

    {"keys": [{"id": "k_acme", "identity": "vendor:acme-support",
               "sha256": "<64 hex>", "scopes": ["learning:read", "receipts:read"],
               "expires_at": "2027-03-31T00:00:00+05:30"}]}

The file is re-read when it changes (checked at most every few seconds), so removing an entry
revokes the key without a restart.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Any, Dict, FrozenSet, Iterable, List, Optional, Sequence, Tuple

# scope -> (which legacy key opened it before scopes existed, what it allows)
SCOPES: Dict[str, Tuple[str, str]] = {
    "inspect": ("agent", "Check inputs, tool calls and outputs; record readbacks and events"),
    "commit": ("agent", "Record that an allowed call ran"),
    "policy:read": ("agent", "Read the active policy"),
    "audit:read": ("agent", "Read the audit feed and verify the chain"),
    "approvals:poll": ("any", "Read one approval request by id"),
    "approvals:read": ("reviewer", "List approval requests"),
    "approvals:decide": ("reviewer", "Approve or reject held calls"),
    "learning:read": ("reviewer", "Read learning cases and content sources"),
    "learning:stats": ("any", "Read learning totals"),
    "learning:label": ("reviewer", "Label or revoke learning cases"),
    "events:read": ("reviewer", "Read a customer's recorded events"),
    "receipts:read": ("reviewer", "Read an action's receipt"),
    "scope:read": ("any", "Read a run's scope"),
    "scope:set": ("any", "Set or narrow a run's scope"),
    "scope:widen": ("reviewer", "Widen a run's scope"),
    "canaries:manage": ("reviewer", "Issue and list decoy values"),
    "baseline:read": ("reviewer", "Read an agent's action baseline"),
    "baseline:write": ("reviewer", "Add to an agent's action baseline"),
    "killswitch:read": ("any", "Read active freezes"),
    "killswitch:freeze": ("any", "Freeze agents"),
    "killswitch:release": ("reviewer", "Lift a freeze"),
    "authority:read": ("reviewer", "Read mandates and other standing authority agents created"),
    "authority:recall": ("reviewer", "Recall standing authority"),
    "access:read": ("reviewer", "Read the record of what named keys did"),
    # Not an endpoint: without it, responses to a named key have customer identifiers masked.
    # Both built-in keys have it, so their responses are unchanged.
    "pii:unmasked": ("any", "See account numbers, VPAs, phone numbers and names unmasked"),
}

AGENT_SCOPES: FrozenSet[str] = frozenset(s for s, (k, _) in SCOPES.items() if k in ("agent", "any"))
# The reviewer key also reads the audit feed and the policy: it is the most trusted key, and the
# operator console needs both.
REVIEWER_SCOPES: FrozenSet[str] = frozenset(
    s for s, (k, _) in SCOPES.items() if k in ("reviewer", "any")) | {"audit:read", "policy:read"}
ALL_SCOPES: FrozenSet[str] = frozenset(SCOPES)
RESERVED = {"agent", "reviewer", "open", "anonymous"}


class AccessError(ValueError):
    """A key file or key entry that cannot be used."""


@dataclass(frozen=True)
class Identity:
    """Who made a request, and what they may do."""

    name: str
    scopes: FrozenSet[str]
    key_id: str = ""
    named: bool = False          # a key from the key file (always logged)
    reviewer: bool = False       # matched the legacy reviewer key
    open: bool = False           # no keys configured at all (local development)

    def can(self, scope: str) -> bool:
        return scope in self.scopes


@dataclass(frozen=True)
class AccessKey:
    id: str
    identity: str
    sha256: str
    scopes: FrozenSet[str]
    expires_at: Optional[float] = None
    note: str = ""

    def expired(self, now: Optional[float] = None) -> bool:
        return self.expires_at is not None and (now if now is not None else time.time()) >= self.expires_at


def digest(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def _when(value: Any) -> Optional[float]:
    if value in (None, ""):
        return None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return float(value)
    try:
        parsed = _dt.datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        raise AccessError("expires_at must be a Unix time or an ISO-8601 date, got %r" % (value,))
    if parsed.tzinfo is None:
        raise AccessError("expires_at %r needs a time zone, e.g. +05:30" % (value,))
    return parsed.timestamp()


def parse_entry(raw: Dict[str, Any]) -> AccessKey:
    if not isinstance(raw, dict):
        raise AccessError("Each key entry must be an object.")
    unknown = set(raw) - {"id", "identity", "sha256", "scopes", "expires_at", "note"}
    if unknown:
        raise AccessError("Key entry has unknown fields %s." % sorted(unknown))
    kid, who, sha = str(raw.get("id") or ""), str(raw.get("identity") or ""), str(raw.get("sha256") or "")
    if not kid or not who:
        raise AccessError("Each key needs an id and an identity.")
    if who.lower() in RESERVED:
        raise AccessError("Identity %r is reserved for the built-in keys." % who)
    if len(sha) != 64 or any(c not in "0123456789abcdef" for c in sha.lower()):
        raise AccessError("Key %s: sha256 must be 64 hex characters (the hash, never the key)." % kid)
    scopes = raw.get("scopes")
    if not isinstance(scopes, list) or not scopes:
        raise AccessError("Key %s: scopes must be a non-empty list." % kid)
    bad = sorted(set(map(str, scopes)) - ALL_SCOPES)
    if bad:
        raise AccessError("Key %s: unknown scopes %s. Known: %s." % (kid, bad, sorted(ALL_SCOPES)))
    return AccessKey(id=kid, identity=who, sha256=sha.lower(), scopes=frozenset(map(str, scopes)),
                     expires_at=_when(raw.get("expires_at")), note=str(raw.get("note") or "")[:200])


def parse_keys(data: Any) -> List[AccessKey]:
    if isinstance(data, dict):
        data = data.get("keys", [])
    if not isinstance(data, list):
        raise AccessError("The key file must be {\"keys\": [...]}.")
    keys = [parse_entry(e) for e in data]
    for label, values in (("id", [k.id for k in keys]), ("key", [k.sha256 for k in keys])):
        if len(values) != len(set(values)):
            raise AccessError("Two entries share the same %s." % label)
    return keys


def new_key(identity: str, scopes: Iterable[str], *, key_id: Optional[str] = None,
            expires_at: Any = None, note: str = "") -> Tuple[str, Dict[str, Any]]:
    """A fresh secret and the entry to put in the key file. Give the secret to the key holder once;
    store only the entry."""
    secret = "fwk_" + secrets.token_urlsafe(32)
    entry = {"id": key_id or "k_" + secrets.token_hex(4), "identity": identity, "sha256": digest(secret),
             "scopes": sorted(set(scopes))}
    if expires_at is not None:
        entry["expires_at"] = expires_at
    if note:
        entry["note"] = note
    parse_entry(entry)  # refuse a bad entry now, not when the gateway loads it
    return secret, entry


class KeyRegistry:
    """The named keys plus the two legacy keys. Thread-safe; re-reads its file when it changes."""

    def __init__(self, *, agent_key: Optional[str] = None, reviewer_key: Optional[str] = None,
                 keys: Sequence[AccessKey] = (), path: Optional[str] = None, reload_s: float = 5.0) -> None:
        self.agent_key = agent_key or None
        self.reviewer_key = reviewer_key or None
        self.path = path
        self.reload_s = reload_s
        self._lock = threading.Lock()
        self._static = list(keys)
        self._file_keys: List[AccessKey] = []
        self._mtime: Optional[float] = None
        self._checked = 0.0
        if path:
            self._load_file()
        self._check_collisions(self.keys())

    # ------------------------------------------------------------------ loading

    def _load_file(self) -> None:
        try:
            mtime = os.stat(self.path).st_mtime
        except FileNotFoundError:
            raise AccessError("Key file %s does not exist." % self.path)
        with open(self.path, "r", encoding="utf-8") as fh:
            keys = parse_keys(json.load(fh))
        self._check_collisions(self._static + keys)
        self._file_keys, self._mtime = keys, mtime

    def _maybe_reload(self) -> None:
        if not self.path:
            return
        now = time.monotonic()
        if now - self._checked < self.reload_s:
            return
        self._checked = now
        try:
            if os.stat(self.path).st_mtime != self._mtime:
                self._load_file()
        except (OSError, ValueError):
            # A broken or missing file must not leave old keys working: drop every file key.
            self._file_keys, self._mtime = [], None

    def _check_collisions(self, keys: Sequence[AccessKey]) -> None:
        legacy = {digest(k) for k in (self.agent_key, self.reviewer_key) if k}
        clash = [k.id for k in keys if k.sha256 in legacy]
        if clash:
            raise AccessError("Key %s is the same secret as a built-in key; give it its own." % clash[0])

    def keys(self) -> List[AccessKey]:
        return list(self._static) + list(self._file_keys)

    @property
    def has_named_keys(self) -> bool:
        with self._lock:
            self._maybe_reload()
            return bool(self._static or self._file_keys)

    @property
    def configured(self) -> bool:
        return bool(self.agent_key or self.reviewer_key or self.path or self._static)

    # ------------------------------------------------------------------ resolving

    def resolve(self, candidates: Sequence[Optional[str]]) -> Tuple[Optional[Identity], Optional[AccessKey]]:
        """(identity, expired key). The second is set only when a named key matched but has expired."""
        supplied = [c for c in candidates if c]
        if not supplied:
            return None, None
        with self._lock:
            self._maybe_reload()
            named = self.keys()
        hashes = {digest(c) for c in supplied}
        for key in named:
            if any(hmac.compare_digest(key.sha256, h) for h in hashes):
                if key.expired():
                    return None, key
                return Identity(name=key.identity, scopes=key.scopes, key_id=key.id, named=True), None
        is_agent = bool(self.agent_key) and any(hmac.compare_digest(c, self.agent_key) for c in supplied)
        is_reviewer = bool(self.reviewer_key) and any(hmac.compare_digest(c, self.reviewer_key) for c in supplied)
        if not (is_agent or is_reviewer):
            return None, None
        scopes = (AGENT_SCOPES if is_agent else frozenset()) | (REVIEWER_SCOPES if is_reviewer else frozenset())
        return Identity(name="reviewer" if is_reviewer else "agent", scopes=scopes, reviewer=is_reviewer), None

    def legacy_open(self, scope: str) -> bool:
        """Would this scope's endpoint have been open with no key, before named keys existed?

        Local development runs with no keys. Once named keys are configured (a key file, even a
        broken or empty one, or keys passed in), nothing is open."""
        if self.path or self._static:
            return False
        kind = SCOPES[scope][0]
        if kind == "agent":
            return not self.agent_key
        if kind == "reviewer":
            return not self.reviewer_key
        return not (self.agent_key or self.reviewer_key)


def load_registry(*, agent_key: Optional[str], reviewer_key: Optional[str],
                  path: Optional[str] = None, keys: Sequence[AccessKey] = ()) -> KeyRegistry:
    path = path or os.environ.get("FAIREWALL_ACCESS_KEYS") or None
    return KeyRegistry(agent_key=agent_key, reviewer_key=reviewer_key, keys=keys, path=path)


# ---------------------------------------------------------------------- masking
#
# The response view for a key without pii:unmasked. Two passes: fields whose name says they hold a
# customer identifier are masked whole (keeping the last 4 characters, which is what a support
# person matches on), and every other string goes through the egress PII redactor plus VPA and
# bare account-number patterns. Bookkeeping fields (hashes, ids, timestamps) are left alone so the
# vendor can still cite a record. Numbers are never touched (amounts, times, sequence numbers).

import re as _re

_VPA = _re.compile(r"(?<![\w.@-])[A-Za-z0-9._-]{2,256}@[A-Za-z][A-Za-z0-9]{1,63}(?![\w@-])")
_ACCOUNT_NO = _re.compile(r"(?<![\w-])\d{9,18}(?![\w-])")
_MASK_FIELDS = {
    "account", "account_no", "account_number", "accounts", "to_account", "from_account",
    "beneficiary", "beneficiary_account", "payee", "payee_id", "vpa", "upi", "upi_id", "payer_vpa",
    "payee_vpa", "mobile", "phone", "email", "customer_name", "beneficiary_name", "payee_name",
    "account_holder", "holder_name", "full_name", "aadhaar", "pan",
}
_KEEP_FIELDS = {
    "hash", "prev_hash", "head", "seq", "request_id", "call_id", "case_id", "key_id", "id",
    "session_id", "fingerprint", "timestamp", "at", "created_at", "decided_at", "expires_at",
    "rule_id", "tool", "event", "action", "status", "scope", "endpoint", "identity",
    "agent_version", "reference", "kind",
}


def _mask_whole(value: str) -> str:
    v = value.strip()
    if "@" in v:
        return "[MASKED]@" + v.rsplit("@", 1)[1][:64]  # keep the bank handle, hide the person
    if len(v) <= 4:
        return "[MASKED]"
    return "[MASKED ending %s]" % v[-4:]


def _mask_text(text: str) -> str:
    from .rules.egress import redact_pii
    text = redact_pii(text)[0]
    text = _VPA.sub(lambda m: "[MASKED:vpa]", text)
    return _ACCOUNT_NO.sub(lambda m: "[MASKED ending %s]" % m.group(0)[-4:], text)


def mask_view(obj: Any, _field: str = "") -> Any:
    """A masked copy of a response body. Never call it on a stored record in place."""
    if isinstance(obj, dict):
        return {k: (v if str(k).lower() in _KEEP_FIELDS else mask_view(v, str(k).lower()))
                for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [mask_view(v, _field) for v in obj]
    if isinstance(obj, str):
        if _field in _MASK_FIELDS:
            return _mask_whole(obj)
        return _mask_text(obj)
    if _field in _MASK_FIELDS and isinstance(obj, int) and not isinstance(obj, bool) and obj > 99999999:
        return _mask_whole(str(obj))  # an account number stored as a number
    return obj


def needs_masking(ident: "Identity") -> bool:
    return not ident.can("pii:unmasked")


# ------------------------------------------------------------------ key file management (CLI)

def expiry(value: Optional[str], now: Optional[float] = None) -> Optional[str]:
    """``90d``, ``12h``, ``30m`` or an ISO date with a time zone -> the ISO string to store."""
    if not value:
        return None
    v = value.strip().lower()
    units = {"d": 86400, "h": 3600, "m": 60}
    if v[-1:] in units and v[:-1].isdigit():
        when = (now if now is not None else time.time()) + int(v[:-1]) * units[v[-1]]
        return _dt.datetime.fromtimestamp(when, _dt.timezone.utc).replace(microsecond=0).isoformat()
    _when(value)  # raises AccessError with a clear message if it is not a usable date
    return value


def read_key_file(path: str) -> List[Dict[str, Any]]:
    """The raw entries of a key file ([] if it does not exist yet). Validates them."""
    if not os.path.exists(path):
        return []
    with open(path, "r", encoding="utf-8") as fh:
        data = json.load(fh)
    parse_keys(data)
    return list(data.get("keys", []) if isinstance(data, dict) else data)


def write_key_file(path: str, entries: List[Dict[str, Any]]) -> None:
    """Validate, then replace the file in one step so a running gateway never reads half of it."""
    parse_keys(entries)
    folder = os.path.dirname(os.path.abspath(path))
    os.makedirs(folder, exist_ok=True)
    tmp = os.path.join(folder, ".%s.%s.tmp" % (os.path.basename(path), secrets.token_hex(4)))
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump({"keys": entries}, fh, indent=2)
        fh.write("\n")
    os.replace(tmp, path)


OPEN = Identity(name="open", scopes=ALL_SCOPES, open=True)

__all__ = ["SCOPES", "AGENT_SCOPES", "REVIEWER_SCOPES", "ALL_SCOPES", "AccessError", "AccessKey", "Identity",
           "KeyRegistry", "load_registry", "new_key", "digest", "parse_keys", "mask_view", "needs_masking",
           "expiry", "read_key_file", "write_key_file", "OPEN"]
