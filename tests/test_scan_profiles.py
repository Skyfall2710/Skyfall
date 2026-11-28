# tests/test_scan_profiles.py — fast/deep/passive tool gating.

import asyncio
import unittest
from unittest import mock

import app as app_module
import config
import main
from api_models import InvestigateRequest


def sample_username_data():
    return {
        "sherlock": {
            "username": "alice",
            "found": [{"site": "GitHub", "url": "https://github.com/alice"}],
        },
        "maigret": {"username": "alice", "found": []},
    }


class TestProfileSelection(unittest.TestCase):
    def test_resolve_scan_profile(self):
        self.assertEqual(config.resolve_scan_profile("fast"), "fast")
        self.assertEqual(config.resolve_scan_profile("passive"), "passive")
        self.assertEqual(config.resolve_scan_profile("bogus"), config.SCAN_PROFILE)

    def test_fast_username_skips_wmn(self):
        with mock.patch.object(main, "run_sherlock", return_value={
                 "username": "alice", "found": []
             }), \
             mock.patch.object(main, "run_maigret", return_value={
                 "username": "alice", "found": []
             }), \
             mock.patch.object(main, "run_wmn") as wmn, \
             mock.patch("builtins.print"):
            data = main.collect_by_username("alice", scan_profile="fast")

        wmn.assert_not_called()
        self.assertEqual(data["scan_profile"], "fast")
        self.assertIn("wmn", data["skipped_tools"])

    def test_deep_username_runs_wmn(self):
        old_enabled = config.WMN_ENABLED
        config.WMN_ENABLED = True
        self.addCleanup(setattr, config, "WMN_ENABLED", old_enabled)

        with mock.patch.object(main, "run_sherlock", return_value={
                 "username": "alice", "found": []
             }), \
             mock.patch.object(main, "run_maigret", return_value={
                 "username": "alice", "found": []
             }), \
             mock.patch.object(main, "run_wmn", return_value=[]) as wmn, \
             mock.patch("builtins.print"):
            main.collect_by_username("alice", scan_profile="deep")

        self.assertTrue(wmn.called)

    def test_passive_domain_only_queries_threatfox(self):
        with mock.patch.object(main, "run_theharvester") as harvester, \
             mock.patch.object(main, "check_many", return_value=[]) as threatfox, \
             mock.patch("builtins.print"):
            data = main.collect_by_domain("example.com", scan_profile="passive")

        harvester.assert_not_called()
        threatfox.assert_called_once_with(["example.com"])
        self.assertIn("theharvester", data["skipped_tools"])

    def test_api_passes_requested_profile(self):
        with mock.patch.object(config, "SCAN_PROFILE", "deep"), \
             mock.patch.object(config, "USE_AI", True), \
             mock.patch.object(app_module, "collect_by_username",
                               return_value=sample_username_data()) as collect, \
             mock.patch.object(app_module, "filter_sites", return_value={"kept": []}), \
             mock.patch.object(app_module, "analyze_filtered", return_value={"summary": "ok"}), \
             mock.patch.object(app_module, "save_report", return_value="/tmp/r.json"), \
             mock.patch("builtins.print"):
            response = asyncio.run(app_module.investigate(InvestigateRequest(
                input_type="username",
                value="alice",
                language="ru",
                use_ai=True,
                scan_profile="fast",
            )))

        collect.assert_called_once_with("alice", scan_profile="fast")
        self.assertEqual(response.scan_profile, "fast")
        self.assertEqual(response.analysis["scan_profile"], "fast")


if __name__ == "__main__":
    unittest.main()
