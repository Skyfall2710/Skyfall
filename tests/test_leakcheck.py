# tests/test_leakcheck.py — Hudson Rock leakcheck.

import unittest
from unittest import mock

import config
import main
from tools import leakcheck


class FakeResponse:
    def __init__(self, status_code=200, payload=None):
        self.status_code = status_code
        self._payload = payload or {}

    def json(self):
        return self._payload


class TestLeakcheckModule(unittest.TestCase):
    def test_normalizes_stealer_records(self):
        payload = {
            "message": "found",
            "stealers": [
                {
                    "computer_name": "DESKTOP-ABC",
                    "date_compromised": "2024-05-01T00:00:00.000Z",
                    "operating_system": "Windows 11",
                    "malware_path": "C:\\evil.exe",
                },
                {
                    "computer_name": "DESKTOP-ABC",
                    "date_compromised": "2024-05-01T00:00:00.000Z",
                },
            ],
        }
        with mock.patch.object(
            leakcheck.requests, "get", return_value=FakeResponse(200, payload)
        ):
            leaks = leakcheck.check_leaks("user@example.com")

        self.assertEqual(len(leaks), 1)
        self.assertEqual(leaks[0]["service"], "DESKTOP-ABC")
        self.assertEqual(leaks[0]["year"], 2024)
        self.assertEqual(leaks[0]["source"], "Hudson Rock")

    def test_explicit_service_and_year(self):
        payload = {
            "breaches": [
                {"service": "ExampleForum", "year": 2021},
                {"service": "ExampleForum", "year": 2021},
            ],
        }
        with mock.patch.object(
            leakcheck.requests, "get", return_value=FakeResponse(200, payload)
        ):
            leaks = leakcheck.check_leaks("user@example.com")
        self.assertEqual(leaks, [{
            "service": "ExampleForum",
            "year": 2021,
            "date": None,
            "source": "Hudson Rock",
        }])

    def test_rate_limit_returns_empty(self):
        with mock.patch.object(
            leakcheck.requests, "get", return_value=FakeResponse(429)
        ):
            leaks = leakcheck.check_leaks("user@example.com")
        self.assertEqual(leaks, [])
        self.assertIn("429", leakcheck.last_error())

    def test_invalid_email_does_not_call_network(self):
        with mock.patch.object(leakcheck.requests, "get") as get:
            self.assertEqual(leakcheck.check_leaks("not-an-email"), [])
        get.assert_not_called()


class TestLeakcheckNormalize(unittest.TestCase):
    def test_leak_observation_and_usable_data(self):
        normalized = main.normalize({
            "scan_profile": "passive",
            "leakcheck": [{
                "service": "DESKTOP-ABC",
                "year": 2024,
                "date": "2024-05-01",
                "source": "Hudson Rock",
            }],
        }, "email", "user@example.com")

        self.assertTrue(normalized["leaks"])
        self.assertTrue(any("[LEAK]" in obs for obs in normalized["observations"]))
        self.assertTrue(main.has_usable_data(normalized))


class TestCollectEmailProfiles(unittest.TestCase):
    def test_fast_profile_skips_holehe_but_runs_leakcheck(self):
        old_profile = config.SCAN_PROFILE
        config.SCAN_PROFILE = "deep"
        self.addCleanup(setattr, config, "SCAN_PROFILE", old_profile)

        with mock.patch.object(main, "run_holehe") as holehe, \
             mock.patch.object(main, "check_emailrep", return_value={
                 "email": "a@example.com", "reputation": "safe",
                 "references": 0, "risk_flags": [], "error": None,
             }), \
             mock.patch.object(main, "check_leaks", return_value=[]) as leaks, \
             mock.patch("builtins.print"):
            data = main.collect_by_email("a@example.com", scan_profile="fast")

        holehe.assert_not_called()
        self.assertTrue(leaks.called)
        self.assertIn("holehe", data["skipped_tools"])

    def test_passive_username_skips_active_tools(self):
        with mock.patch.object(main, "run_sherlock") as sherlock, \
             mock.patch.object(main, "run_maigret") as maigret, \
             mock.patch.object(main, "run_wmn") as wmn, \
             mock.patch("builtins.print"):
            data = main.collect_by_username("alice", scan_profile="passive")

        sherlock.assert_not_called()
        maigret.assert_not_called()
        wmn.assert_not_called()
        self.assertEqual(data["scan_profile"], "passive")
        self.assertIn("sherlock", data["skipped_tools"])

    def test_fast_domain_skips_harvester_and_threatfox(self):
        with mock.patch.object(main, "run_theharvester") as harvester, \
             mock.patch.object(main, "check_many") as threatfox, \
             mock.patch("builtins.print"):
            data = main.collect_by_domain("example.com", scan_profile="fast")

        harvester.assert_not_called()
        threatfox.assert_not_called()
        self.assertIn("theharvester", data["skipped_tools"])
        self.assertIn("threatfox", data["skipped_tools"])


if __name__ == "__main__":
    unittest.main()
