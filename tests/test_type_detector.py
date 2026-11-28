# tests/test_type_detector.py — automatic input type detection.

import unittest

from utils.type_detector import (
    clean_value,
    detect_input_type,
    normalize_input,
)


class TestTypeDetector(unittest.TestCase):
    def test_email(self):
        self.assertEqual(detect_input_type("user@example.com"), "email")
        self.assertEqual(detect_input_type("USER+tag@Example.COM"), "email")
        self.assertEqual(detect_input_type("  a.b@sub.example.co.uk  "), "email")

    def test_username(self):
        self.assertEqual(detect_input_type("alice"), "username")
        self.assertEqual(detect_input_type("alice_99"), "username")
        self.assertEqual(detect_input_type("@alice"), "username")
        self.assertEqual(detect_input_type("t.me/alice"), "username")
        self.assertEqual(detect_input_type("https://t.me/alice"), "username")

    def test_domain(self):
        self.assertEqual(detect_input_type("example.com"), "domain")
        self.assertEqual(detect_input_type("sub.example.co.uk"), "domain")
        self.assertEqual(detect_input_type("https://sub.example.co.uk/path"), "domain")
        self.assertEqual(detect_input_type("www.example.com/path"), "domain")

    def test_unknown(self):
        for value in ("", "ab", "not a value", "foo@bar", "1.2.3.4",
                      "http://localhost", "@bad-name"):
            self.assertEqual(detect_input_type(value), "unknown", value)

    def test_normalize_cleans_values(self):
        self.assertEqual(normalize_input("  @alice "), ("username", "alice"))
        self.assertEqual(normalize_input("t.me/alice"), ("username", "alice"))
        self.assertEqual(
            normalize_input("https://sub.example.co.uk/path?q=1"),
            ("domain", "sub.example.co.uk"),
        )
        self.assertEqual(
            normalize_input("USER@Example.COM"),
            ("email", "user@example.com"),
        )
        self.assertEqual(normalize_input("www.example.com"), ("domain", "example.com"))

    def test_clean_value_for_forced_type(self):
        self.assertEqual(clean_value("@alice", "username"), "alice")
        self.assertEqual(clean_value("t.me/alice", "username"), "alice")
        self.assertEqual(clean_value("https://example.com/x", "domain"), "example.com")
        self.assertEqual(clean_value("User@Example.com", "email"), "user@example.com")


if __name__ == "__main__":
    unittest.main()
