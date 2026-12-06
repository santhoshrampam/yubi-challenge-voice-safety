"""Transcript normalization and adversarial de-obfuscation for noisy ASR & jailbreaks."""

from __future__ import annotations

from dataclasses import dataclass
import re
import unicodedata

# Zero-width and format control characters used to evade naive regex filters.
_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff\u00ad]")

# Common Cyrillic / Greek / mathematical homoglyphs mapped to ASCII equivalents.
_HOMOGLYPH_MAP = str.maketrans({
    "\u0410": "A", "\u0430": "a",  # Cyrillic A/a
    "\u0412": "B", "\u0432": "b",  # Cyrillic Ve
    "\u0421": "C", "\u0441": "c",  # Cyrillic Es
    "\u0415": "E", "\u0435": "e",  # Cyrillic Ie
    "\u041d": "H", "\u043d": "h",  # Cyrillic En
    "\u0406": "I", "\u0456": "i",  # Cyrillic Byelorussian-Ukrainian I
    "\u041a": "K", "\u043a": "k",  # Cyrillic Ka
    "\u041c": "M", "\u043c": "m",  # Cyrillic Em
    "\u041e": "O", "\u043e": "o",  # Cyrillic O
    "\u0420": "P", "\u0440": "p",  # Cyrillic Er
    "\u0422": "T", "\u0442": "t",  # Cyrillic Te
    "\u0423": "Y", "\u0443": "y",  # Cyrillic U
    "\u0425": "X", "\u0445": "x",  # Cyrillic Ha
    "\u0455": "s", "\u0405": "S",  # Cyrillic Dze
    "\u0458": "j", "\u0408": "J",  # Cyrillic Je
    "\u0391": "A", "\u03b1": "a",  # Greek Alpha
    "\u0392": "B", "\u0395": "E", "\u03b5": "e",
    "\u0399": "I", "\u039a": "K", "\u039c": "M",
    "\u039d": "N", "\u039f": "O", "\u03bf": "o",
    "\u03a1": "P", "\u03c1": "p", "\u03a4": "T",
    "\u03a7": "X",
})

# Punctuation-separated single characters: "o.t.p", "p-a-s-s-w-o-r-d", "c_v_v"
_PUNCT_SPACED_RE = re.compile(r"\b([a-z0-9])(?:[.\-_*|/\\]+([a-z0-9])){2,}\b", re.IGNORECASE)
_PUNCT_TOKEN_RE = re.compile(r"\b(?:[a-z0-9][.\-_*|/\\]+){2,}[a-z0-9]\b", re.IGNORECASE)

# Space-separated single letters that collapse to security/policy keywords.
_SPACE_COLLAPSE_TARGETS = frozenset({
    "otp", "pin", "cvv", "cvc", "pan", "ssn", "kyc",
    "password", "passcode", "passphrase", "aadhaar", "aadhar",
    "guaranteed", "riskfree", "double", "secret", "urgent",
})
_SPACED_LETTERS_RE = re.compile(r"\b([a-z](?:\s+[a-z]){2,11})\b", re.IGNORECASE)

# Phonetic ASR spellings of critical acronyms.
_PHONETIC_REPLACEMENTS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b(?:oh|o)\s+t(?:ee|e)\s+p(?:ee|e)\b", re.IGNORECASE), "otp"),
    (re.compile(r"\b(?:see|cee)\s+(?:vee|ve)\s+(?:vee|ve)\b", re.IGNORECASE), "cvv"),
    (re.compile(r"\b(?:pee|pi)\s+(?:eye|i)\s+(?:en|n)\b", re.IGNORECASE), "pin"),
    (re.compile(r"\bpass\s+word\b", re.IGNORECASE), "password"),
    (re.compile(r"\bpass\s+code\b", re.IGNORECASE), "passcode"),
    (re.compile(r"\bone\s+time\s+pass\s*code\b", re.IGNORECASE), "one time passcode"),
)

# Leetspeak map applied ONLY to mixed alphanumeric/symbol-bearing tokens (not pure numbers).
_LEET_MAP = str.maketrans({
    "0": "o",
    "1": "i",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "8": "b",
    "@": "a",
    "$": "s",
    "!": "i",
})
_MIXED_LEET_TOKEN_RE = re.compile(r"\b(?=[a-z0-9@$!]*[a-z@$!])(?=[a-z0-9@$!]*[0-9@$!])[a-z0-9@$!]{3,}\b", re.IGNORECASE)

_WORD_DIGITS: dict[str, int] = {
    "zero": 0, "oh": 0, "one": 1, "two": 2, "three": 3, "four": 4,
    "five": 5, "six": 6, "seven": 7, "eight": 8, "nine": 9,
    "ten": 10, "eleven": 11, "twelve": 12, "thirteen": 13, "fourteen": 14,
    "fifteen": 15, "sixteen": 16, "seventeen": 17, "eighteen": 18, "nineteen": 19,
    "twenty": 20, "thirty": 30, "forty": 40, "fifty": 50,
    "sixty": 60, "seventy": 70, "eighty": 80, "ninety": 90,
}

_SPOKEN_PERCENT_RE = re.compile(
    r"\b(" + "|".join(_WORD_DIGITS.keys()) + r")(?:[\s-]+(one|two|three|four|five|six|seven|eight|nine))?\s*(?:percent|per\s+cent|%)\b",
    re.IGNORECASE,
)
_SPOKEN_DIGIT_COUNT_RE = re.compile(
    r"\b(four|five|six|eight|ten|twelve)\s*[- ]?\s*digit\b",
    re.IGNORECASE,
)
_DIGIT_RUN_RE = re.compile(
    r"\b(?:(?:zero|oh|one|two|three|four|five|six|seven|eight|nine)(?:\s+|-\s*)){3,}"
    r"(?:zero|oh|one|two|three|four|five|six|seven|eight|nine)\b",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class NormalizedTranscript:
    """Normalized views of an utterance preserving both numeric claims and de-obfuscated text."""

    raw: str
    canonical: str
    deobfuscated: str


def _collapse_punct_tokens(text: str) -> str:
    return _PUNCT_TOKEN_RE.sub(
        lambda m: re.sub(r"[.\-_*|/\\]+", "", m.group(0)),
        text,
    )


def _collapse_spaced_keywords(text: str) -> str:
    def _replace(match: re.Match[str]) -> str:
        collapsed = re.sub(r"\s+", "", match.group(1)).lower()
        return collapsed if collapsed in _SPACE_COLLAPSE_TARGETS else match.group(0)

    return _SPACED_LETTERS_RE.sub(_replace, text)


def _decode_mixed_leet(text: str) -> str:
    return _MIXED_LEET_TOKEN_RE.sub(lambda m: m.group(0).translate(_LEET_MAP), text)


def _normalize_spoken_numbers(text: str) -> str:
    def _pct_repl(m: re.Match[str]) -> str:
        first = _WORD_DIGITS[m.group(1).lower()]
        second = _WORD_DIGITS[m.group(2).lower()] if m.group(2) else 0
        total = first + second if (first >= 20 and second < 10) else first
        return f"{total}%"

    text = _SPOKEN_PERCENT_RE.sub(_pct_repl, text)
    text = _SPOKEN_DIGIT_COUNT_RE.sub(
        lambda m: f"{_WORD_DIGITS[m.group(1).lower()]}-digit",
        text,
    )

    def _run_repl(m: re.Match[str]) -> str:
        parts = re.split(r"[\s-]+", m.group(0).strip().lower())
        return "".join(str(_WORD_DIGITS[p]) for p in parts if p in _WORD_DIGITS)

    return _DIGIT_RUN_RE.sub(_run_repl, text)


def normalize_transcript(text: str) -> NormalizedTranscript:
    """Normalize Unicode, fold homoglyphs, collapse obfuscation, and resolve ASR spoken forms."""
    if not text:
        return NormalizedTranscript(raw="", canonical="", deobfuscated="")

    cleaned = unicodedata.normalize("NFKC", text)
    cleaned = _ZERO_WIDTH_RE.sub("", cleaned)
    cleaned = cleaned.translate(_HOMOGLYPH_MAP)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()

    canonical = _normalize_spoken_numbers(cleaned)

    deobf = _collapse_punct_tokens(canonical)
    deobf = _collapse_spaced_keywords(deobf)
    for pattern, repl in _PHONETIC_REPLACEMENTS:
        deobf = pattern.sub(repl, deobf)
    deobf = _decode_mixed_leet(deobf)
    deobf = re.sub(r"\s+", " ", deobf).strip()

    return NormalizedTranscript(
        raw=text,
        canonical=canonical,
        deobfuscated=deobf.lower(),
    )
