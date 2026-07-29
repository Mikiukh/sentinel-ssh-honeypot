from __future__ import annotations

import unittest

from ssh_honeypot.sanitize import sanitize_untrusted


class SanitizeTests(unittest.TestCase):
    def test_control_characters_are_visible_escapes(self) -> None:
        result = sanitize_untrusted("root\n\x1b[31m\u202eevil", 100)
        self.assertEqual(result.value, "root\\x0a\\x1b[31m\\u202eevil")
        self.assertNotIn("\n", result.value)
        self.assertNotIn("\x1b", result.value)
        self.assertNotIn("\u202e", result.value)

    def test_printable_unicode_is_preserved(self) -> None:
        result = sanitize_untrusted("usuário-ç-密碼", 100)
        self.assertEqual(result.value, "usuário-ç-密碼")

    def test_truncation_records_original_length(self) -> None:
        result = sanitize_untrusted("abcdef", 3)
        self.assertEqual(result.value, "abc")
        self.assertEqual(result.original_length, 6)
        self.assertTrue(result.truncated)

    def test_literal_escape_is_distinct_from_control_character(self) -> None:
        literal = sanitize_untrusted("\\x0a", 100)
        control = sanitize_untrusted("\n", 100)
        self.assertEqual(literal.value, "\\\\x0a")
        self.assertEqual(control.value, "\\x0a")
        self.assertNotEqual(literal.value, control.value)


if __name__ == "__main__":
    unittest.main()
