# tests/test_correlation.py — YAML correlation rules.

import os
import tempfile
import unittest

import correlation


def normalized_with_sites(*sites):
    return {
        "input_type": "username",
        "input_value": "alice",
        "sites": [{"site": site, "url": f"https://{site}/alice"} for site in sites],
        "emails": [],
        "ips": [],
        "nicks": ["alice"],
        "observations": [],
    }


class TestCorrelationRules(unittest.TestCase):
    def test_repository_rules_load(self):
        rules = correlation.load_rules()
        ids = {rule["id"] for rule in rules}
        self.assertIn("github-twitter", ids)
        self.assertGreaterEqual(len(rules), 4)

    def test_pair_rule_matches_distinct_sites(self):
        normalized = normalized_with_sites("github.com", "twitter.com")
        matches = correlation.apply_correlation_rules(normalized)

        ids = {item["id"] for item in matches}
        self.assertIn("github-twitter", ids)
        self.assertTrue(any(
            obs.startswith("[CORRELATION]") for obs in normalized["observations"]
        ))

    def test_rule_does_not_match_missing_second_site(self):
        normalized = normalized_with_sites("github.com")
        matches = correlation.apply_correlation_rules(normalized)
        self.assertNotIn("github-twitter", {item["id"] for item in matches})

    def test_custom_contains_and_regex_rules(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "custom.yaml")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("""
version: 1
rules:
  - id: contains-paste
    when:
      all:
        - field: site
          operator: contains
          value: paste
    then:
      confidence: high
      reason: pastebin-like site
  - id: regex-nick
    when:
      any:
        - field: nick
          operator: regex
          value: "^ali"
    then:
      confidence: low
""")
            normalized = normalized_with_sites("pastebin.com")
            matches = correlation.apply_correlation_rules(normalized, directory=tmp)

        ids = {item["id"] for item in matches}
        self.assertEqual(ids, {"contains-paste", "regex-nick"})

    def test_normalize_invokes_engine_before_analysis(self):
        import main
        normalized = main.normalize({
            "sherlock": {
                "username": "alice",
                "found": [
                    {"site": "GitHub", "url": "https://github.com/alice"},
                    {"site": "Twitter", "url": "https://twitter.com/alice"},
                ],
            },
            "maigret": {"username": "alice", "found": []},
        }, "username", "alice")

        self.assertTrue(normalized["correlations"])
        self.assertTrue(any(
            obs.startswith("[CORRELATION]") for obs in normalized["observations"]
        ))

    def test_rule_evidence_and_confidence(self):
        normalized = normalized_with_sites("github.com", "twitter.com")
        matches = correlation.apply_correlation_rules(normalized)
        match = next(item for item in matches if item["id"] == "github-twitter")
        self.assertEqual(match["confidence"], "medium")
        self.assertTrue(match["evidence"])
        self.assertIn("Кросс-платформенный", match["reason"])


if __name__ == "__main__":
    unittest.main()
