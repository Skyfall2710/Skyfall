# tests/test_image_geoloc.py — EXIF/GPS, OCR, geolens fallback, endpoint.

import asyncio
import io
import os
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from fastapi import HTTPException
from PIL import Image
from starlette.datastructures import Headers, UploadFile

import app as app_module
import config
from tools import image_geoloc


def make_jpeg(path: str, exif=None):
    image = Image.new("RGB", (32, 32), (90, 120, 150))
    if exif is not None:
        image.save(path, exif=exif, quality=90)
    else:
        image.save(path, quality=90)


def make_upload(data: bytes, filename: str = "photo.jpg",
                content_type: str = "image/jpeg") -> UploadFile:
    return UploadFile(
        filename=filename,
        file=io.BytesIO(data),
        headers=Headers({"content-type": content_type}),
    )


class TestExifExtraction(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, "photo.jpg")

    def test_gps_and_camera_are_extracted(self):
        exif = Image.Exif()
        exif[271] = "TestMake"
        exif[272] = "TestModel"
        exif[36867] = "2024:06:21 12:34:56"
        exif[34853] = {
            1: "N", 2: (55.0, 45.0, 0.0),
            3: "E", 4: (37.0, 37.0, 0.0),
            5: 0, 6: 150.0,
        }
        make_jpeg(self.path, exif=exif)

        result = image_geoloc.extract_exif(self.path)

        self.assertTrue(result["available"])
        self.assertEqual(result["make"], "TestMake")
        self.assertEqual(result["model"], "TestModel")
        self.assertEqual(result["datetime"], "2024:06:21 12:34:56")
        self.assertAlmostEqual(result["gps"]["lat"], 55.75, places=4)
        self.assertAlmostEqual(result["gps"]["lon"], 37.6166667, places=4)
        self.assertIn("openstreetmap.org", result["gps"]["map_url"])

    def test_missing_exif_is_graceful(self):
        make_jpeg(self.path)
        result = image_geoloc.extract_exif(self.path)
        self.assertFalse(result["available"])
        self.assertIsNone(result["gps"])


class TestOcrAndGeolens(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, "photo.jpg")
        make_jpeg(self.path)

    def test_missing_tesseract_is_reported(self):
        with mock.patch.object(image_geoloc, "_resolve_binary", return_value=None):
            result = image_geoloc._run_ocr(self.path)
        self.assertFalse(result["available"])
        self.assertEqual(result["text"], "")
        self.assertIn("Tesseract", result["reason"])

    def test_tesseract_text_is_returned(self):
        completed = subprocess.CompletedProcess(
            args=[], returncode=0, stdout="Harbor sign 42\n", stderr="",
        )
        with mock.patch.object(
            image_geoloc, "_resolve_binary", return_value="/usr/bin/tesseract"
        ), mock.patch.object(
            image_geoloc.subprocess, "run", return_value=completed
        ):
            result = image_geoloc._run_ocr(self.path)
        self.assertTrue(result["available"])
        self.assertIn("Harbor", result["text"])

    def test_missing_geolens_sets_manual_reason(self):
        with mock.patch.object(image_geoloc, "_resolve_binary", return_value=None):
            result = image_geoloc._run_geolens(self.path)
        self.assertFalse(result["available"])
        self.assertEqual(result["reason"], "Анализ теней недоступен")
        self.assertTrue(result["manual_measurement_required"])

    def test_installed_geolens_is_used_but_shadow_is_manual(self):
        completed = subprocess.CompletedProcess(
            args=[], returncode=0,
            stdout='{"has_exif": true, "gps": null}', stderr="",
        )
        with mock.patch.object(
            image_geoloc, "_resolve_binary", return_value="/usr/bin/geolens"
        ), mock.patch.object(
            image_geoloc.subprocess, "run", return_value=completed
        ):
            result = image_geoloc._run_geolens(self.path)
        self.assertTrue(result["available"])
        self.assertFalse(result["shadow_estimated"])
        self.assertTrue(result["manual_measurement_required"])
        self.assertIn("Тени", result["reason"])


class TestAnalyzeImageGeo(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, "photo.jpg")
        make_jpeg(self.path)

    def test_returns_required_keys_and_disclaimer(self):
        with mock.patch.object(image_geoloc, "_resolve_binary", return_value=None):
            result = image_geoloc.analyze_image_geo(self.path)

        self.assertIn("exif", result)
        self.assertIn("shadow_analysis", result)
        self.assertIn("ocr_text", result)
        self.assertEqual(
            result["disclaimer"],
            "Это помощник. Точное место определяет человек. "
            "Тени требуют ручного измерения.",
        )
        self.assertEqual(result["shadow_analysis"]["reason"], "Анализ теней недоступен")
        self.assertEqual(result["ocr_text"], "")

    def test_missing_file_is_graceful(self):
        result = image_geoloc.analyze_image_geo("/nonexistent/photo.jpg")
        self.assertFalse(result["exif"]["available"])
        self.assertEqual(result["shadow_analysis"]["reason"], "Анализ теней недоступен")


class TestGeolocateEndpoint(unittest.TestCase):
    def test_endpoint_returns_json_and_cleans_temp_file(self):
        tmp_dir = tempfile.mkdtemp(prefix="skyfall_geo_test_")
        self.addCleanup(shutil.rmtree, tmp_dir, True)
        payload = b"\xff\xd8\xff\xe0fake-jpeg"
        upload = make_upload(payload)

        analysis = {
            "exif": {"available": True, "gps": None, "model": "Test"},
            "shadow_analysis": {
                "available": False,
                "reason": "Анализ теней недоступен",
            },
            "ocr_text": "hello",
            "ocr": {"available": True, "text": "hello"},
            "disclaimer": image_geoloc.DISCLAIMER,
            "warnings": [image_geoloc.DISCLAIMER],
            "note": "manual",
        }

        with mock.patch.object(app_module.tempfile, "mkdtemp", return_value=tmp_dir), \
             mock.patch.object(app_module, "analyze_image_geo", return_value=analysis):
            response = asyncio.run(app_module.geolocate_image(upload))

        self.assertTrue(response.ok)
        self.assertEqual(response.ocr_text, "hello")
        self.assertEqual(response.exif["model"], "Test")
        self.assertFalse(os.path.exists(os.path.join(tmp_dir, "upload.jpg")))

    def test_endpoint_rejects_non_image(self):
        upload = make_upload(b"text", filename="notes.txt", content_type="text/plain")
        with self.assertRaises(HTTPException) as ctx:
            asyncio.run(app_module.geolocate_image(upload))
        self.assertEqual(ctx.exception.status_code, 400)

    def test_endpoint_returns_error_shape_when_analysis_fails(self):
        tmp_dir = tempfile.mkdtemp(prefix="skyfall_geo_test_")
        self.addCleanup(shutil.rmtree, tmp_dir, True)
        upload = make_upload(b"\xff\xd8\xff\xe0fake-jpeg")
        with mock.patch.object(app_module.tempfile, "mkdtemp", return_value=tmp_dir), \
             mock.patch.object(
                 app_module, "analyze_image_geo", side_effect=RuntimeError("boom")
             ):
            response = asyncio.run(app_module.geolocate_image(upload))

        self.assertFalse(response.ok)
        self.assertIn("boom", response.error)
        self.assertEqual(response.shadow_analysis["reason"], "Анализ теней недоступен")


if __name__ == "__main__":
    unittest.main()
