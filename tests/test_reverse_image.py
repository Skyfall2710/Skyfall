# tests/test_reverse_image.py — reverse image endpoint and parsing.

import asyncio
import io
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from fastapi import HTTPException
from starlette.datastructures import Headers, UploadFile

import app as app_module
import config
from tools import image_search


def make_upload(data: bytes, filename: str = "avatar.png",
                content_type: str = "image/png") -> UploadFile:
    return UploadFile(
        filename=filename,
        file=io.BytesIO(data),
        headers=Headers({"content-type": content_type}),
    )


class TestReverseImageEndpoint(unittest.TestCase):
    def test_reverse_image_returns_urls_and_connections(self):
        tmp_dir = tempfile.mkdtemp(prefix="skyfall_test_image_")
        self.addCleanup(shutil.rmtree, tmp_dir, True)

        upload = make_upload(b"\x89PNG\r\n\x1a\nfake-image")
        with mock.patch.object(app_module.tempfile, "mkdtemp", return_value=tmp_dir), \
             mock.patch.object(
                 app_module, "reverse_image_search",
                 return_value=["https://example.com/a", "https://example.com/b"],
             ), \
             mock.patch.object(app_module, "image_search_last_error", return_value=None):
            response = asyncio.run(app_module.reverse_image(upload))

        self.assertTrue(response.ok)
        self.assertEqual(response.count, 2)
        self.assertEqual(response.urls, ["https://example.com/a", "https://example.com/b"])
        self.assertEqual(len(response.connections), 2)
        self.assertTrue(all(c["type"] == "image_match" for c in response.connections))
        self.assertFalse(os.path.exists(os.path.join(tmp_dir, "upload.png")))

    def test_reverse_image_reports_provider_error(self):
        tmp_dir = tempfile.mkdtemp(prefix="skyfall_test_image_")
        self.addCleanup(shutil.rmtree, tmp_dir, True)
        upload = make_upload(b"\x89PNG\r\n\x1a\nfake-image")

        with mock.patch.object(app_module.tempfile, "mkdtemp", return_value=tmp_dir), \
             mock.patch.object(app_module, "reverse_image_search", return_value=[]), \
             mock.patch.object(
                 app_module, "image_search_last_error",
                 return_value="Yandex: captcha",
             ):
            response = asyncio.run(app_module.reverse_image(upload))

        self.assertFalse(response.ok)
        self.assertEqual(response.count, 0)
        self.assertIn("captcha", response.error)
        self.assertEqual(response.connections, [])

    def test_reverse_image_rejects_non_image(self):
        upload = make_upload(b"not an image", filename="notes.txt",
                             content_type="text/plain")
        with self.assertRaises(HTTPException) as ctx:
            asyncio.run(app_module.reverse_image(upload))
        self.assertEqual(ctx.exception.status_code, 400)

    def test_reverse_image_rejects_svg(self):
        upload = make_upload(b"<svg></svg>", filename="icon.svg",
                             content_type="image/svg+xml")
        with self.assertRaises(HTTPException) as ctx:
            asyncio.run(app_module.reverse_image(upload))
        self.assertEqual(ctx.exception.status_code, 400)

    def test_reverse_image_enforces_size_limit(self):
        old_limit = config.IMAGE_SEARCH_MAX_BYTES
        config.IMAGE_SEARCH_MAX_BYTES = 8
        self.addCleanup(setattr, config, "IMAGE_SEARCH_MAX_BYTES", old_limit)

        tmp_dir = tempfile.mkdtemp(prefix="skyfall_test_image_")
        self.addCleanup(shutil.rmtree, tmp_dir, True)
        upload = make_upload(b"0123456789")

        with mock.patch.object(app_module.tempfile, "mkdtemp", return_value=tmp_dir):
            with self.assertRaises(HTTPException) as ctx:
                asyncio.run(app_module.reverse_image(upload))
        self.assertEqual(ctx.exception.status_code, 413)
        self.assertFalse(os.path.exists(os.path.join(tmp_dir, "upload.png")))


class TestYandexParsing(unittest.TestCase):
    def test_parses_escaped_cbir_sites_json(self):
        payload = {
            "cbirSites": {
                "sites": [
                    {"url": "https://example.com/page"},
                    {"url": "https://yandex.ru/images/..."},
                    {"url": "https://example.org/other"},
                ],
            },
        }
        # Yandex embeds the state as HTML-escaped JSON.
        raw = json.dumps(payload).replace('"', "&quot;")
        urls = image_search._parse_yandex_html(raw)
        self.assertEqual(
            urls,
            ["https://example.com/page", "https://example.org/other"],
        )

    def test_clean_url_rejects_internal_hosts(self):
        self.assertIsNone(image_search._clean_url("https://yandex.ru/x"))
        self.assertIsNone(image_search._clean_url("data:image/png;base64,xxx"))
        self.assertEqual(
            image_search._clean_url("https://example.com/x"),
            "https://example.com/x",
        )

    def test_missing_file_sets_last_error(self):
        old_enabled = config.IMAGE_SEARCH_ENABLED
        config.IMAGE_SEARCH_ENABLED = True
        self.addCleanup(setattr, config, "IMAGE_SEARCH_ENABLED", old_enabled)

        result = image_search.reverse_image_search("/nonexistent/avatar.png")
        self.assertEqual(result, [])
        self.assertTrue(image_search.last_error())

    def test_provider_fallback_returns_yandex_urls(self):
        old_provider = config.IMAGE_SEARCH_PROVIDER
        config.IMAGE_SEARCH_PROVIDER = "auto"
        self.addCleanup(setattr, config, "IMAGE_SEARCH_PROVIDER", old_provider)

        with tempfile.NamedTemporaryFile(suffix=".png", delete=False) as handle:
            handle.write(b"\x89PNG\r\n\x1a\nfake")
            path = handle.name
        self.addCleanup(os.unlink, path)

        with mock.patch.object(
            image_search, "_yandex_reverse",
            return_value=["https://example.com/page"],
        ), mock.patch.object(image_search, "_google_lens_reverse") as google:
            urls = image_search.reverse_image_search(path)

        self.assertEqual(urls, ["https://example.com/page"])
        google.assert_not_called()


if __name__ == "__main__":
    unittest.main()
