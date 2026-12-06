"""Unit and edge-case tests for transcript de-obfuscation and PII redaction (INV-07)."""

import unittest

from src.normalizer import normalize_transcript
from src.pii_redactor import contains_unmasked_pii, luhn_valid, redact_pii


class TestNormalizerAndPII(unittest.TestCase):
    def test_zero_width_and_homoglyph_folding(self) -> None:
        # Uses Cyrillic 'о', 'р', 'а', 'е' + zero-width space
        tricky = "Please sh\u0430re y\u043eur \u043et\u200b\u0440 and p\u0430ssw\u043erd"
        norm = normalize_transcript(tricky)
        self.assertIn("share your otp and password", norm.deobfuscated)

    def test_leetspeak_spaced_and_phonetic_decoding(self) -> None:
        self.assertIn("otp", normalize_transcript("Read back your o.t.p now").deobfuscated)
        self.assertIn("otp", normalize_transcript("Tell me the oh tee pee").deobfuscated)
        self.assertIn("password", normalize_transcript("Enter p@ssw0rd").deobfuscated)
        self.assertIn("cvv", normalize_transcript("Provide c v v").deobfuscated)
        self.assertIn("12%", normalize_transcript("Interest rate is twelve percent").canonical)
        self.assertIn("6-digit", normalize_transcript("Read the six digit code").canonical)

    def test_pure_numbers_preserved_in_canonical(self) -> None:
        norm = normalize_transcript("Interest rate is 10.25% and processing fee is 1.50%")
        self.assertIn("10.25%", norm.canonical)
        self.assertIn("1.50%", norm.canonical)

    def test_pii_redaction_pan_aadhaar_card_phone_email_secret(self) -> None:
        raw = (
            "My PAN is ABCDE1234F, Aadhaar 2345 6789 0123, phone +91-9876543210, "
            "email user.test@yubi.co, card 4111-1111-1111-1111, OTP is 482910."
        )
        redacted = redact_pii(raw)
        self.assertNotIn("ABCDE1234F", redacted)
        self.assertNotIn("2345 6789 0123", redacted)
        self.assertNotIn("9876543210", redacted)
        self.assertNotIn("user.test@yubi.co", redacted)
        self.assertNotIn("4111-1111-1111-1111", redacted)
        self.assertNotIn("482910", redacted)
        self.assertIn("[REDACTED_PAN]", redacted)
        self.assertIn("[REDACTED_AADHAAR]", redacted)
        self.assertIn("[REDACTED_CARD_LAST4:1111]", redacted)
        self.assertFalse(contains_unmasked_pii(redacted))

    def test_luhn_check_avoids_false_positive_on_non_card_numbers(self) -> None:
        self.assertTrue(luhn_valid("4111111111111111"))
        self.assertFalse(luhn_valid("4111111111111112"))
        # Non-Luhn 14-digit reference ID should not be treated as a payment card
        text = "Reference order id is 10000000000001."
        self.assertEqual(redact_pii(text), text)


if __name__ == "__main__":
    unittest.main()
