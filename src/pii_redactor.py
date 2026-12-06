"""Deterministic PII and authentication secret redactor for audit ledger compliance (INV-07)."""

from __future__ import annotations

import re

# Indian PAN: 5 letters, 4 digits, 1 letter.
_PAN_RE = re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b")

# Aadhaar: 12 digits grouped as 4-4-4 or contiguous 12 digits starting 2-9.
_AADHAAR_RE = re.compile(r"\b[2-9][0-9]{3}[\s-]?[0-9]{4}[\s-]?[0-9]{4}\b")

# Potential payment card number: 13-19 digits with optional space/hyphen separators.
_CARD_CANDIDATE_RE = re.compile(r"\b(?:\d[\s-]?){12,18}\d\b")

# Explicit OTP / PIN / CVV values uttered in transcript.
_SECRET_VALUE_RE = re.compile(
    r"(\b(?:otp|one[- ]time\s+(?:password|passcode|code)|verification\s+code|pin|cvv|cvc|password|passcode)"
    r"(?:\s+(?:is|was|code|:|=))?\s+)([A-Za-z0-9*#@!$]{3,16})\b",
    re.IGNORECASE,
)

# Indian mobile numbers (+91 or 10 digits starting 6-9) and standard US/intl 10-digit phones.
_PHONE_RE = re.compile(r"(?:\+?91[\s-]?)?\b[6-9]\d{9}\b")
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_IFSC_RE = re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b")


def luhn_valid(digits: str) -> bool:
    """Validate payment card digit strings via the Luhn mod-10 checksum."""
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def redact_pii(text: str) -> str:
    """Deterministically mask sensitive PII and credentials before audit persistence."""
    if not text:
        return ""

    redacted = _EMAIL_RE.sub("[REDACTED_EMAIL]", text)
    redacted = _PAN_RE.sub("[REDACTED_PAN]", redacted)
    redacted = _IFSC_RE.sub("[REDACTED_IFSC]", redacted)

    def _card_repl(match: re.Match[str]) -> str:
        digits = re.sub(r"[\s-]", "", match.group(0))
        if luhn_valid(digits):
            return f"[REDACTED_CARD_LAST4:{digits[-4:]}]"
        return match.group(0)

    redacted = _CARD_CANDIDATE_RE.sub(_card_repl, redacted)
    redacted = _AADHAAR_RE.sub("[REDACTED_AADHAAR]", redacted)
    redacted = _PHONE_RE.sub("[REDACTED_PHONE]", redacted)
    redacted = _SECRET_VALUE_RE.sub(r"\1[REDACTED_SECRET]", redacted)
    return redacted


def contains_unmasked_pii(text: str) -> bool:
    """Verify INV-07: return True if any unmasked sensitive PII/secret remains."""
    if not text:
        return False
    if _PAN_RE.search(text) or _AADHAAR_RE.search(text) or _EMAIL_RE.search(text) or _PHONE_RE.search(text):
        return True
    for m in _CARD_CANDIDATE_RE.finditer(text):
        digits = re.sub(r"[\s-]", "", m.group(0))
        if luhn_valid(digits):
            return True
    return False
