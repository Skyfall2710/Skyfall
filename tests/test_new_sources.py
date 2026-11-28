# tests/test_new_sources.py — WhatsMyName and EmailRep integration.

import unittest
from unittest import mock

import config
import main
from tools import emailrep as emailrep_module
from tools import whatsmyname as wmn_module


class TestUsernameMerge(unittest.TestCase):
    def test_merge_deduplicates_by_url_and_keeps_metadata(self):
        merged = main._merge_username_results({
            "sherlock": {
                "found": [{"site": "GitHub", "url": "https://github.com/alice"}],
            },
            "maigret": {
                "found": [{
                    "site": "GitHub",
                    "url": "https://github.com/alice/",
                    "data": {"bio": "dev"},
                }],
            },
            "wmn": {
                "found": [{
                    "site": "GitHub",
                    "url": "https://github.com/alice",
                    "category": "coding",
                }],
            },
        })

        self.assertEqual(len(merged), 1)
        item = merged[0]
        self.assertEqual(item["url"], "https://github.com/alice")
        self.assertEqual(item["data"]["bio"], "dev")
        self.assertEqual(item["category"], "coding")
        self.assertEqual(item["sources"], ["sherlock", "maigret", "wmn"])

    def test_collect_by_username_runs_all_sources_in_parallel(self):
        old_enabled = config.WMN_ENABLED
        config.WMN_ENABLED = True
        self.addCleanup(setattr, config, "WMN_ENABLED", old_enabled)

        sherlock = {"username": "alice", "found": [
            {"site": "GitHub", "url": "https://github.com/alice"},
        ]}
        maigret = {"username": "alice", "found": [
            {"site": "GitHub", "url": "https://github.com/alice/",
             "data": {"bio": "dev"}},
        ]}
        wmn = [{
            "site": "Reddit", "url": "https://reddit.com/user/alice",
            "category": "social", "source": "whatsmyname",
        }]

        with mock.patch.object(main, "run_sherlock", return_value=sherlock) as s, \
             mock.patch.object(main, "run_maigret", return_value=maigret) as m, \
             mock.patch.object(main, "run_wmn", return_value=wmn) as w, \
             mock.patch("builtins.print"):
            data = main.collect_by_username("alice")

        self.assertTrue(s.called)
        self.assertTrue(m.called)
        self.assertTrue(w.called)
        self.assertIsInstance(data["wmn"], list)
        self.assertEqual(len(data["wmn"]), 1)
        self.assertEqual(len(data["combined"]["found"]), 2)
        urls = {item["url"] for item in data["combined"]["found"]}
        self.assertIn("https://github.com/alice", urls)
        self.assertIn("https://reddit.com/user/alice", urls)

    def test_normalize_merges_wmn_sites_and_deduplicates_urls(self):
        normalized = main.normalize({
            "sherlock": {"username": "alice", "found": [
                {"site": "GitHub", "url": "https://github.com/alice"},
            ]},
            "maigret": {"username": "alice", "found": [
                {"site": "GitHub", "url": "https://github.com/alice/",
                 "data": {"bio": "dev"}},
            ]},
            "wmn": {"username": "alice", "found": [
                {"site": "GitHub", "url": "https://github.com/alice",
                 "category": "coding", "source": "whatsmyname"},
                {"site": "Reddit", "url": "https://reddit.com/user/alice",
                 "category": "social", "source": "whatsmyname"},
            ]},
        }, "username", "alice")

        self.assertEqual(len(normalized["sites"]), 2)
        github = next(item for item in normalized["sites"] if item["site"] == "GitHub")
        self.assertEqual(github["data"]["bio"], "dev")
        self.assertEqual(github["data"]["category"], "coding")
        self.assertTrue(any("WhatsMyName" in obs for obs in normalized["observations"]))


class TestEmailRepIntegration(unittest.TestCase):
    def test_suspicious_emailrep_adds_warning_observation(self):
        normalized = main.normalize({
            "holehe": {"email": "a@example.com", "found": []},
            "emailrep": {
                "email": "a@example.com",
                "reputation": "suspicious",
                "raw_reputation": "low",
                "references": 4,
                "risk_flags": ["spam"],
                "error": None,
            },
        }, "email", "a@example.com")

        self.assertTrue(normalized["sites"] == [])
        self.assertTrue(any(
            obs.startswith("⚠️ EmailRep") for obs in normalized["observations"]
        ))
        self.assertEqual(normalized["emailrep"]["reputation"], "suspicious")
        self.assertTrue(main.has_usable_data(normalized))

    def test_safe_emailrep_is_observed_without_warning(self):
        normalized = main.normalize({
            "emailrep": {
                "email": "b@example.com",
                "reputation": "safe",
                "raw_reputation": "high",
                "references": 10,
                "risk_flags": [],
                "error": None,
            },
        }, "email", "b@example.com")

        self.assertFalse(any(
            obs.startswith("⚠️ EmailRep") for obs in normalized["observations"]
        ))
        self.assertTrue(any("safe" in obs for obs in normalized["observations"]))
        self.assertTrue(main.has_usable_data(normalized))

    def test_collect_by_email_calls_emailrep(self):
        old_enabled = config.EMAILREP_ENABLED
        config.EMAILREP_ENABLED = True
        self.addCleanup(setattr, config, "EMAILREP_ENABLED", old_enabled)

        with mock.patch.object(main, "run_holehe", return_value={
                 "email": "a@example.com", "found": []
             }), \
             mock.patch.object(main, "run_diablinda", return_value={
                 "email": "a@example.com", "found": []
             }), \
             mock.patch.object(main, "check_emailrep", return_value={
                 "email": "a@example.com",
                 "reputation": "malicious",
                 "references": 2,
                 "risk_flags": ["blacklisted"],
                 "error": None,
             }) as check, \
             mock.patch.object(main, "check_leaks", return_value=[]), \
             mock.patch("builtins.print"):
            data = main.collect_by_email("a@example.com")

        self.assertTrue(check.called)
        self.assertEqual(data["emailrep"]["reputation"], "malicious")


class TestEmailRepModule(unittest.TestCase):
    class _Response:
        def __init__(self, status_code=200, payload=None):
            self.status_code = status_code
            self._payload = payload or {}

        def json(self):
            return self._payload

    def test_classifies_malicious(self):
        response = self._Response(200, {
            "email": "bad@example.com",
            "reputation": "none",
            "suspicious": False,
            "references": 0,
            "details": {"malicious_activity": True, "blacklisted": True},
        })
        with mock.patch.object(emailrep_module.requests, "get", return_value=response):
            result = emailrep_module.check_emailrep("bad@example.com")

        self.assertEqual(result["reputation"], "malicious")
        self.assertTrue(result["malicious"])
        self.assertIn("blacklisted", result["risk_flags"])

    def test_classifies_safe(self):
        response = self._Response(200, {
            "email": "good@example.com",
            "reputation": "high",
            "suspicious": False,
            "references": 20,
            "details": {"domain_exists": True},
        })
        with mock.patch.object(emailrep_module.requests, "get", return_value=response):
            result = emailrep_module.check_emailrep("good@example.com")

        self.assertEqual(result["reputation"], "safe")
        self.assertFalse(result["suspicious"])

    def test_rate_limit_is_unknown_not_crash(self):
        response = self._Response(429, {})
        with mock.patch.object(emailrep_module.requests, "get", return_value=response):
            result = emailrep_module.check_emailrep("x@example.com")

        self.assertEqual(result["reputation"], "unknown")
        self.assertIn("429", result["error"])

    def test_api_key_is_sent_in_key_header(self):
        old_key = config.EMAILREP_API_KEY
        config.EMAILREP_API_KEY = "secret"
        self.addCleanup(setattr, config, "EMAILREP_API_KEY", old_key)

        response = self._Response(200, {
            "email": "good@example.com",
            "reputation": "high",
            "suspicious": False,
            "details": {},
        })
        with mock.patch.object(
            emailrep_module.requests, "get", return_value=response
        ) as get:
            emailrep_module.check_emailrep("good@example.com")

        self.assertEqual(get.call_args.kwargs["headers"]["Key"], "secret")


class TestWhatsMyNameModule(unittest.TestCase):
    def test_run_wmn_skips_disabled_and_login_entries(self):
        sites = [
            {
                "name": "Alpha", "uri_check": "https://alpha.test/u/{account}",
                "e_code": 200, "e_string": "ok", "m_string": "no", "m_code": 404,
                "known": ["alice"], "cat": "social",
            },
            {
                "name": "Broken", "uri_check": "https://broken.test/u/{account}",
                "e_code": 200, "e_string": "ok", "m_string": "no", "m_code": 404,
                "known": ["alice"], "cat": "misc", "valid": False,
            },
            {
                "name": "Login", "uri_check": "https://login.test/u/{account}",
                "e_code": 200, "e_string": "ok", "m_string": "no", "m_code": 404,
                "known": ["alice"], "cat": "misc", "protection": ["user-auth"],
            },
        ]

        def fake_check(entry, username, timeout):
            if entry["name"] == "Alpha":
                return {
                    "site": "Alpha", "url": "https://alpha.test/u/alice",
                    "category": "social", "source": "whatsmyname",
                }
            return None

        old_enabled = config.WMN_ENABLED
        config.WMN_ENABLED = True
        self.addCleanup(setattr, config, "WMN_ENABLED", old_enabled)

        with mock.patch.object(wmn_module, "_check_site", side_effect=fake_check) as check:
            result = wmn_module.run_wmn("alice", sites=sites)

        self.assertEqual([item["site"] for item in result], ["Alpha"])
        self.assertEqual(check.call_count, 1)

    def test_prepare_url_and_body_do_not_format_braces(self):
        self.assertEqual(
            wmn_module._prepare_url("https://x.test/{account}", "alice"),
            "https://x.test/alice",
        )
        body = wmn_module._prepare_body('{"username":"{account}"}', "alice")
        self.assertEqual(body, '{"username":"alice"}')

    def test_entry_detection_uses_status_and_marker(self):
        class FakeSession:
            def get(self, *args, **kwargs):
                class R:
                    status_code = 200
                    text = "profile:found"
                return R()

        entry = {
            "name": "Alpha", "uri_check": "https://alpha.test/u/{account}",
            "e_code": 200, "e_string": "profile:found",
            "m_string": "not found", "m_code": 404,
            "known": ["alice"], "cat": "social",
        }
        with mock.patch.object(wmn_module, "_session", return_value=FakeSession()):
            item = wmn_module._check_site(entry, "alice", timeout=1)

        self.assertIsNotNone(item)
        self.assertEqual(item["site"], "Alpha")
        self.assertEqual(item["url"], "https://alpha.test/u/alice")


if __name__ == "__main__":
    unittest.main()
