# tests/test_dorks.py — AI Dorking: prompt, runner, pipeline, API flag.

import asyncio
import unittest
from unittest import mock

import config
import main
import app as app_module
from api_models import InvestigateRequest
from tools import dork_runner


class TestDorkPrompt(unittest.TestCase):
    def test_prompt_contains_target_and_json_contract(self):
        prompt = config.build_dork_prompt(
            username="alice",
            email="alice@example.com",
            domain="example.com",
        )
        self.assertIn("alice", prompt)
        self.assertIn("alice@example.com", prompt)
        self.assertIn("example.com", prompt)
        self.assertIn('"dorks"', prompt)
        self.assertIn("site:", prompt)
        self.assertIn("intitle:", prompt)
        self.assertIn("5–10", prompt)

    def test_prompt_uses_only_provided_target(self):
        prompt = config.build_dork_prompt(username="alice")
        self.assertIn('username: "alice"', prompt)
        self.assertNotIn("email:", prompt.split("ЦЕЛЬ:", 1)[1].split("ОБЯЗАТЕЛЬНЫЕ", 1)[0])


class TestDorkExtraction(unittest.TestCase):
    def test_extracts_and_deduplicates(self):
        result = {
            "dorks": [
                "site:pastebin.com alice",
                "site:pastebin.com alice",
                "intitle:index of example.com",
                "",
                123,
            ],
        }
        dorks = main._extract_dorks(result)
        self.assertEqual(dorks, [
            "site:pastebin.com alice",
            "intitle:index of example.com",
            "123",
        ])

    def test_caps_at_ten(self):
        result = {"dorks": [f"query {index}" for index in range(20)]}
        self.assertEqual(len(main._extract_dorks(result)), 10)

    def test_invalid_response_returns_empty(self):
        self.assertEqual(main._extract_dorks({"error": "timeout"}), [])
        self.assertEqual(main._extract_dorks(None), [])


class TestDorkRunner(unittest.TestCase):
    class FakeDDGS:
        def __init__(self):
            self.queries = []

        def text(self, query, region=None, safesearch=None, max_results=None):
            self.queries.append(query)
            return [
                {
                    "title": f"Title for {query}",
                    "href": f"https://example.com/{len(self.queries)}",
                    "body": "Snippet",
                },
                {
                    "title": "Duplicate",
                    "href": "https://example.com/1",
                    "body": "Duplicate URL",
                },
            ]

    def test_returns_normalized_top_results(self):
        old_delay = config.DORK_SEARCH_DELAY
        config.DORK_SEARCH_DELAY = 0.0
        self.addCleanup(setattr, config, "DORK_SEARCH_DELAY", old_delay)

        with mock.patch.object(dork_runner, "_load_ddgs", return_value=self.FakeDDGS):
            results = dork_runner.run_dorks([
                "site:pastebin.com alice",
                "site:github.com alice",
            ])

        self.assertTrue(results)
        self.assertLessEqual(len(results), config.DORK_MAX_RESULTS)
        self.assertEqual(set(results[0]), {"title", "url", "snippet", "dork"})
        self.assertEqual(len({item["url"] for item in results}), len(results))

    def test_disabled_returns_empty(self):
        old_enabled = config.DORKS_ENABLED
        config.DORKS_ENABLED = False
        self.addCleanup(setattr, config, "DORKS_ENABLED", old_enabled)

        self.assertEqual(dork_runner.run_dorks(["site:example.com x"]), [])
        self.assertIn("отключ", dork_runner.last_error())

    def test_missing_dependency_is_reported(self):
        old_enabled = config.DORKS_ENABLED
        config.DORKS_ENABLED = True
        self.addCleanup(setattr, config, "DORKS_ENABLED", old_enabled)

        with mock.patch.object(dork_runner, "_load_ddgs", return_value=None):
            self.assertEqual(dork_runner.run_dorks(["site:example.com x"]), [])
        self.assertIn("ddgs", dork_runner.last_error())


class TestDorkStage(unittest.TestCase):
    def test_stage_adds_observations_and_payload(self):
        normalized = {"observations": []}
        data = {}
        results = [{
            "title": "Paste",
            "url": "https://pastebin.com/abc",
            "snippet": "snippet",
            "dork": 'site:pastebin.com "alice"',
        }]

        with mock.patch.object(main, "generate_dorks", return_value=['site:pastebin.com "alice"']), \
             mock.patch.object(main, "run_dorks", return_value=results), \
             mock.patch.object(main, "dork_last_error", return_value=None), \
             mock.patch("builtins.print"):
            payload = main.run_dork_stage("username", "alice", normalized, data)

        self.assertEqual(payload["queries"], ['site:pastebin.com "alice"'])
        self.assertEqual(payload["results"], results)
        self.assertEqual(normalized["dorks"], results)
        self.assertTrue(any(
            obs.startswith("Google Dork Found: https://pastebin.com/abc")
            for obs in normalized["observations"]
        ))
        self.assertEqual(data["dorks"], payload)
        self.assertTrue(main.has_usable_data(normalized))

    def test_generate_dorks_uses_llm_response(self):
        with mock.patch.object(
            main, "_call_llm",
            return_value={"dorks": ["site:example.com alice"]},
        ) as call:
            dorks = main.generate_dorks("username", "alice")

        self.assertEqual(dorks, ["site:example.com alice"])
        self.assertTrue(call.called)

    def test_generate_dorks_handles_llm_error(self):
        with mock.patch.object(main, "_call_llm", return_value={"error": "timeout"}):
            self.assertEqual(main.generate_dorks("email", "a@example.com"), [])


class TestDorkPipeline(unittest.TestCase):
    def test_run_cycle_calls_dork_stage_when_enabled(self):
        sample_data = {
            "sherlock": {
                "username": "alice",
                "found": [{"site": "GitHub", "url": "https://github.com/alice"}],
            },
            "maigret": {"username": "alice", "found": []},
        }
        dork_payload = {"queries": ["site:example.com alice"], "results": [], "error": None}

        with mock.patch.object(config, "USE_AI", True), \
             mock.patch.object(main, "collect_by_username", return_value=sample_data), \
             mock.patch.object(main, "run_dork_stage", return_value=dork_payload) as stage, \
             mock.patch.object(main, "filter_sites", return_value={"kept": []}), \
             mock.patch.object(main, "analyze_filtered", return_value={"summary": "ok"}), \
             mock.patch.object(main, "save_report", return_value="/tmp/r.json"), \
             mock.patch("builtins.print"):
            result = main.run_cycle("username", "alice", use_dorks=True)

        self.assertTrue(stage.called)
        self.assertEqual(result["analysis"]["dorks"], dork_payload)

    def test_run_cycle_skips_dorks_in_raw_mode(self):
        sample_data = {
            "sherlock": {
                "username": "alice",
                "found": [{"site": "GitHub", "url": "https://github.com/alice"}],
            },
            "maigret": {"username": "alice", "found": []},
        }
        old_use_ai = config.USE_AI
        config.USE_AI = False
        self.addCleanup(setattr, config, "USE_AI", old_use_ai)

        with mock.patch.object(main, "collect_by_username", return_value=sample_data), \
             mock.patch.object(main, "run_dork_stage") as stage, \
             mock.patch.object(main, "save_report", return_value="/tmp/r.json"), \
             mock.patch("builtins.print"):
            main.run_cycle("username", "alice", use_dorks=True)

        stage.assert_not_called()


class TestDorkApiFlag(unittest.TestCase):
    def test_api_passes_use_dorks_and_returns_payload(self):
        sample_data = {
            "sherlock": {
                "username": "alice",
                "found": [{"site": "GitHub", "url": "https://github.com/alice"}],
            },
            "maigret": {"username": "alice", "found": []},
        }
        dork_payload = {"queries": ["site:example.com alice"], "results": [], "error": None}

        with mock.patch.object(config, "USE_AI", True), \
             mock.patch.object(app_module, "collect_by_username", return_value=sample_data), \
             mock.patch.object(app_module, "run_dork_stage", return_value=dork_payload) as stage, \
             mock.patch.object(app_module, "filter_sites", return_value={"kept": []}), \
             mock.patch.object(app_module, "analyze_filtered", return_value={"summary": "ok"}), \
             mock.patch.object(app_module, "save_report", return_value="/tmp/r.json"), \
             mock.patch("builtins.print"):
            response = asyncio.run(app_module.investigate(InvestigateRequest(
                input_type="username",
                value="alice",
                language="ru",
                use_ai=True,
                use_dorks=True,
            )))

        self.assertTrue(stage.called)
        self.assertEqual(response.analysis["dorks"], dork_payload)

    def test_api_does_not_run_dorks_by_default(self):
        sample_data = {
            "sherlock": {
                "username": "alice",
                "found": [{"site": "GitHub", "url": "https://github.com/alice"}],
            },
            "maigret": {"username": "alice", "found": []},
        }

        with mock.patch.object(config, "USE_AI", True), \
             mock.patch.object(app_module, "collect_by_username", return_value=sample_data), \
             mock.patch.object(app_module, "run_dork_stage") as stage, \
             mock.patch.object(app_module, "filter_sites", return_value={"kept": []}), \
             mock.patch.object(app_module, "analyze_filtered", return_value={"summary": "ok"}), \
             mock.patch.object(app_module, "save_report", return_value="/tmp/r.json"), \
             mock.patch("builtins.print"):
            asyncio.run(app_module.investigate(InvestigateRequest(
                input_type="username",
                value="alice",
                language="ru",
                use_ai=True,
            )))

        stage.assert_not_called()


if __name__ == "__main__":
    unittest.main()
