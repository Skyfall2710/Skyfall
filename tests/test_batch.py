# tests/test_batch.py — CLI batch and /api/investigate-batch.

import asyncio
import io
import os
import tempfile
import unittest
from unittest import mock

from starlette.datastructures import Headers, UploadFile

import app as app_module
import main


def make_upload(text: str, filename: str = "list.txt") -> UploadFile:
    return UploadFile(
        filename=filename,
        file=io.BytesIO(text.encode("utf-8")),
        headers=Headers({"content-type": "text/plain"}),
    )


def fake_investigate_response(input_type: str, value: str):
    return app_module.InvestigateResponse(
        input=value,
        input_type=input_type,
        collected_at="2026-01-01T00:00:00",
        language="ru",
        raw_data={},
        filtered={},
        analysis={"summary": f"ok {value}", "input_type": input_type},
        report_path=f"/tmp/report_{value}.json",
        mode="ai",
        ai_used=True,
        llm_provider="ollama",
        llm_model="test",
    )


class TestBatchCli(unittest.TestCase):
    def test_read_lines_skips_blanks_and_comments(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "list.txt")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("\n# comment\n alice \n\nuser@example.com\n")
            lines = main._read_batch_lines(path)
        self.assertEqual(lines, ["alice", "user@example.com"])

    def test_run_batch_detects_each_line_and_skips_unknown(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "list.txt")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("alice\nuser@example.com\nnot a value\n")

            with mock.patch.object(
                main, "run_cycle", return_value={"path": "/tmp/r.json"}
            ) as run_cycle, mock.patch("builtins.print"):
                summary = main.run_batch(path)

        self.assertEqual(summary["total"], 3)
        self.assertEqual(summary["processed"], 2)
        self.assertEqual(summary["skipped"], 1)
        calls = [call.args[:2] for call in run_cycle.call_args_list]
        self.assertIn(("username", "alice"), calls)
        self.assertIn(("email", "user@example.com"), calls)

    def test_forced_type_cleans_value(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "list.txt")
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("@alice\n")

            with mock.patch.object(
                main, "run_cycle", return_value={"path": "/tmp/r.json"}
            ) as run_cycle, mock.patch("builtins.print"):
                main.run_batch(path, forced_type="username")

        self.assertEqual(
            run_cycle.call_args.args[:2],
            ("username", "alice"),
        )


class TestBatchApi(unittest.TestCase):
    def test_auto_detection_returns_per_line_types(self):
        upload = make_upload("alice\nuser@example.com\nunknown value\n")
        calls = []

        async def fake_investigate(req):
            calls.append((req.input_type, req.value))
            return fake_investigate_response(req.input_type, req.value)

        with mock.patch.object(app_module, "investigate", side_effect=fake_investigate):
            response = asyncio.run(app_module.investigate_batch(
                file=upload,
                input_type="auto",
                language="ru",
                use_ai=True,
                use_dorks=False,
            ))

        self.assertEqual(response.total, 3)
        self.assertEqual(response.processed, 2)
        self.assertEqual(response.skipped, 1)
        self.assertEqual(len(response.results), 3)
        self.assertEqual(response.results[0].input_type, "username")
        self.assertEqual(response.results[0].value, "alice")
        self.assertIn("[1/3]", response.results[0].message)
        self.assertIn("Определено как: username", response.results[0].message)
        self.assertEqual(response.results[1].input_type, "email")
        self.assertEqual(response.results[2].status, "unknown")
        self.assertEqual(calls, [("username", "alice"), ("email", "user@example.com")])

    def test_forced_type_cleans_all_lines(self):
        upload = make_upload("@alice\n@bob\n")
        calls = []

        async def fake_investigate(req):
            calls.append((req.input_type, req.value))
            return fake_investigate_response(req.input_type, req.value)

        with mock.patch.object(app_module, "investigate", side_effect=fake_investigate):
            response = asyncio.run(app_module.investigate_batch(
                file=upload,
                input_type="username",
                language="ru",
                use_ai=True,
                use_dorks=False,
            ))

        self.assertEqual(calls, [("username", "alice"), ("username", "bob")])
        self.assertEqual(response.processed, 2)

    def test_unknown_only_file_skips_without_calling_investigate(self):
        upload = make_upload("not a value\nfoo@bar\n")
        with mock.patch.object(app_module, "investigate") as investigate:
            response = asyncio.run(app_module.investigate_batch(
                file=upload,
                input_type="auto",
                language="ru",
                use_ai=True,
                use_dorks=False,
            ))

        investigate.assert_not_called()
        self.assertEqual(response.skipped, 2)
        self.assertEqual(response.processed, 0)

    def test_empty_file(self):
        upload = make_upload("\n# comment\n")
        response = asyncio.run(app_module.investigate_batch(
            file=upload,
            input_type="auto",
            language="ru",
            use_ai=True,
            use_dorks=False,
        ))
        self.assertEqual(response.total, 0)
        self.assertEqual(response.results, [])

    def test_english_messages(self):
        upload = make_upload("alice\n")

        async def fake_investigate(req):
            return fake_investigate_response(req.input_type, req.value)

        with mock.patch.object(app_module, "investigate", side_effect=fake_investigate):
            response = asyncio.run(app_module.investigate_batch(
                file=upload,
                input_type="auto",
                language="en",
                use_ai=False,
                use_dorks=False,
            ))
        self.assertIn("Detected as: username", response.results[0].message)


if __name__ == "__main__":
    unittest.main()
