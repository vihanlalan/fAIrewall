"""Shared helpers: identifier-shaped values (accounts, UPI ids, emails) and spoken amounts.

Used by the readback, provenance and fan-in rules. Only *identifier-shaped* values count as
destinations here: a payee nickname such as "Landlord" means something different for every
customer, so it can never be compared across customers or traced back to a message.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional, Set

# Argument names whose value is where money or data goes.
DEST_KEYS = {
    "to", "recipient", "payee", "payee_id", "beneficiary", "beneficiary_account", "account",
    "account_no", "account_number", "account_id", "to_account", "biller_account", "iban", "upi",
    "upi_id", "vpa", "destination", "phone", "phone_number", "mobile", "wallet", "email",
}
# Argument names whose value is a name the customer should hear in a readback.
NAME_KEYS = {"to", "payee", "beneficiary", "biller", "recipient"}

_DIGIT_RUN = re.compile(r"(?<!\d)\d(?:[ \-]?\d){8,17}(?!\d)")
_PLAIN_DIGITS = re.compile(r"(?<!\d)\d{9,18}(?!\d)")
_HANDLE = re.compile(r"[a-z0-9][a-z0-9._\-]*@[a-z0-9][a-z0-9\-]*(?:\.[a-z0-9\-]+)*", re.I)
_HANDLE_FULL = re.compile(r"[a-z0-9][a-z0-9._\-]*@[a-z0-9][a-z0-9\-]*(?:\.[a-z0-9\-]+)*")


def normalize(value: Any) -> Optional[str]:
    """``acct:<digits>`` for a 9-18 digit account or phone, ``id:<handle>`` for a UPI id or
    email, else None (names, amounts, short codes)."""
    if isinstance(value, bool) or value is None:
        return None
    s = str(value).strip().lower()
    digits = re.sub(r"[\s\-]", "", s)
    if digits.isdigit() and 9 <= len(digits) <= 18:
        return "acct:" + digits
    s = s.rstrip(".")
    if _HANDLE_FULL.fullmatch(s):
        return "id:" + s
    return None


def in_text(text: str) -> Set[str]:
    """Every identifier that appears anywhere in a piece of text."""
    out: Set[str] = set()
    for rx in (_DIGIT_RUN, _PLAIN_DIGITS):
        for m in rx.finditer(text or ""):
            n = normalize(m.group(0))
            if n:
                out.add(n)
    for m in _HANDLE.finditer(text or ""):
        n = normalize(m.group(0))
        if n:
            out.add(n)
    return out


def in_arguments(arguments: Dict[str, Any]) -> Dict[str, str]:
    """``{normalized: raw}`` for identifier-shaped values under destination-named arguments."""
    out: Dict[str, str] = {}
    for key, value in (arguments or {}).items():
        if str(key).lower() not in DEST_KEYS:
            continue
        values: Iterable[Any] = value if isinstance(value, (list, tuple)) else [value]
        for v in values:
            n = normalize(v)
            if n:
                out[n] = str(v)
    return out


def verified(policy: Any) -> Set[str]:
    return {n for n in (normalize(v) for v in getattr(policy, "verified_destinations", None) or []) if n}


def show(identifier: str) -> str:
    return identifier.split(":", 1)[1]


def inr(n: float) -> str:
    """Rupees with Indian digit grouping: Rs 1,50,000."""
    whole = int(round(n))
    s = str(abs(whole))
    if len(s) > 3:
        head, tail = s[:-3], s[-3:]
        head = re.sub(r"(\d)(?=(\d\d)+$)", r"\1,", head)
        s = head + "," + tail
    return "Rs " + ("-" if whole < 0 else "") + s


# ------------------------------------------------------------------ spoken amounts

_UNITS = {
    # English
    "zero": 0, "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7,
    "eight": 8, "nine": 9, "ten": 10, "eleven": 11, "twelve": 12, "thirteen": 13, "fourteen": 14,
    "fifteen": 15, "sixteen": 16, "seventeen": 17, "eighteen": 18, "nineteen": 19, "twenty": 20,
    "thirty": 30, "forty": 40, "fifty": 50, "sixty": 60, "seventy": 70, "eighty": 80, "ninety": 90,
    # Hindi, romanised (the common spellings)
    "ek": 1, "do": 2, "teen": 3, "tin": 3, "chaar": 4, "char": 4, "paanch": 5, "panch": 5,
    "chhe": 6, "chhah": 6, "saat": 7, "aath": 8, "nau": 9, "das": 10, "gyarah": 11, "gyaarah": 11,
    "barah": 12, "baarah": 12, "terah": 13, "chaudah": 14, "pandrah": 15, "pandhrah": 15,
    "solah": 16, "satrah": 17, "atharah": 18, "athaarah": 18, "unnis": 19, "unees": 19,
    "bees": 20, "bis": 20, "ikkis": 21, "ikkees": 21, "baais": 22, "bais": 22, "teis": 23,
    "tees": 30, "chaubees": 24, "chaubis": 24, "pachchees": 25, "pachees": 25, "pachis": 25,
    "chalis": 40, "chaalees": 40, "chalees": 40, "pachaas": 50, "pachas": 50, "sattar": 70,
    "assi": 80, "nabbe": 90, "dedh": 1.5, "dhai": 2.5, "dhaai": 2.5,
    # Hindi, Devanagari
    "एक": 1, "दो": 2, "तीन": 3, "चार": 4, "पांच": 5, "पाँच": 5, "छह": 6, "छः": 6, "सात": 7,
    "आठ": 8, "नौ": 9, "दस": 10, "ग्यारह": 11, "बारह": 12, "तेरह": 13, "चौदह": 14, "पंद्रह": 15,
    "पन्द्रह": 15, "सोलह": 16, "सत्रह": 17, "अठारह": 18, "उन्नीस": 19, "बीस": 20, "इक्कीस": 21,
    "बाईस": 22, "तेईस": 23, "चौबीस": 24, "पच्चीस": 25, "तीस": 30, "चालीस": 40, "पचास": 50,
    "साठ": 60, "सत्तर": 70, "अस्सी": 80, "नब्बे": 90, "डेढ़": 1.5, "ढाई": 2.5,
}
# Quarter and half idioms: they modify the number that follows. "paune do lakh" is 1.75 lakh,
# "sawa do lakh" 2.25 lakh, "saade teen hazaar" 3,500. Reading them as plain "do lakh" would let
# a Rs 2,00,000 call pass a readback the customer heard as Rs 1,75,000.
_MODIFIERS = {
    "paune": -0.25, "paone": -0.25, "pone": -0.25, "पौने": -0.25,
    "sawa": 0.25, "sava": 0.25, "savva": 0.25, "सवा": 0.25,
    "saade": 0.5, "sade": 0.5, "saadhe": 0.5, "sadhe": 0.5, "साढ़े": 0.5, "साढे": 0.5,
}
_HUNDRED = {"hundred", "sau", "सौ"}
_BIG = {
    "thousand": 1e3, "hazaar": 1e3, "hazar": 1e3, "hajar": 1e3, "हज़ार": 1e3, "हजार": 1e3,
    "lakh": 1e5, "lakhs": 1e5, "lac": 1e5, "lacs": 1e5, "लाख": 1e5,
    "crore": 1e7, "crores": 1e7, "karod": 1e7, "karor": 1e7, "करोड़": 1e7, "करोड": 1e7,
}
_TOKEN = re.compile(r"\d[\d,]*(?:\.\d+)?|[ऀ-ॿ]+|[a-zA-Z]+")
_DEVANAGARI_DIGITS = str.maketrans("०१२३४५६७८९", "0123456789")


def spoken_amounts(text: str) -> List[float]:
    """Every amount a sentence states, in rupees: "Rs 2,400", "two thousand four hundred",
    "chaubees sau" (24 hundred), "दो हज़ार", "1.5 lakh". Other numbers in the sentence (an
    account's last digits) come back too; callers compare, they do not pick one."""
    out: List[float] = []
    total = current = 0.0
    active = False
    modifier = 0.0  # a pending paune/sawa/saade, applied to the next number word

    def flush() -> None:
        nonlocal total, current, active, modifier
        if active and total + current > 0:
            out.append(total + current)
        total = current = 0.0
        active = False
        modifier = 0.0

    for tok in _TOKEN.findall((text or "").translate(_DEVANAGARI_DIGITS)):
        low = tok.lower()
        if tok[0].isdigit():
            flush()
            try:
                current = float(tok.replace(",", ""))
            except ValueError:
                continue
            active = True
        elif low in _MODIFIERS:
            if current:
                # "do hazaar saade ..." does not occur; a modifier starts a new group.
                total += current
                current = 0.0
            modifier = _MODIFIERS[low]
            active = True
        elif low in _UNITS:
            current += _UNITS[low] + modifier
            modifier = 0.0
            active = True
        elif low in _HUNDRED:
            current = (current or 1 + modifier) * 100
            modifier = 0.0
            active = True
        elif low in _BIG:
            total += (current or 1 + modifier) * _BIG[low]
            current = 0.0
            modifier = 0.0
            active = True
        elif low == "and" and active:
            continue
        else:
            flush()
    flush()
    return out
