# tests/test_extension.py — static checks for the browser extension.

import json
import unittest
from pathlib import Path


EXT = Path(__file__).resolve().parent.parent / "extension"


class TestExtensionManifest(unittest.TestCase):
    def setUp(self):
        self.manifest = json.loads((EXT / "manifest.json").read_text(encoding="utf-8"))

    def test_manifest_v3_and_permissions(self):
        self.assertEqual(self.manifest["manifest_version"], 3)
        for permission in ("contextMenus", "activeTab", "scripting"):
            self.assertIn(permission, self.manifest["permissions"])
        self.assertIn(
            "http://127.0.0.1:8000/*",
            self.manifest["host_permissions"],
        )

    def test_background_and_popup_are_wired(self):
        self.assertEqual(
            self.manifest["background"]["service_worker"],
            "background.js",
        )
        self.assertEqual(self.manifest["action"]["default_popup"], "popup.html")
        self.assertTrue((EXT / "background.js").is_file())
        self.assertTrue((EXT / "popup.html").is_file())
        self.assertTrue((EXT / "popup.js").is_file())
        self.assertTrue((EXT / "popup.css").is_file())

    def test_firefox_manifest_variant(self):
        firefox = json.loads((EXT / "manifest.firefox.json").read_text(encoding="utf-8"))
        self.assertEqual(firefox["manifest_version"], 3)
        self.assertEqual(firefox["background"]["scripts"], ["background.js"])
        self.assertIn("gecko", firefox["browser_specific_settings"])
        for permission in ("contextMenus", "activeTab", "scripting"):
            self.assertIn(permission, firefox["permissions"])

    def test_icons_exist(self):
        for size in (16, 32, 48, 128):
            self.assertTrue((EXT / "icons" / f"icon{size}.png").is_file())
            self.assertEqual(
                self.manifest["icons"][str(size)],
                f"icons/icon{size}.png",
            )


class TestExtensionBehaviour(unittest.TestCase):
    def test_context_menu_and_api_call(self):
        source = (EXT / "background.js").read_text(encoding="utf-8")
        self.assertIn("Investigate with Skyfall", source)
        self.assertIn("contexts: ['selection']", source)
        self.assertIn("http://127.0.0.1:8000/api/investigate", source)
        self.assertIn("input_type: 'username'", source)
        self.assertIn("info.selectionText", source)

    def test_popup_form_and_summary(self):
        html = (EXT / "popup.html").read_text(encoding="utf-8")
        js = (EXT / "popup.js").read_text(encoding="utf-8")
        for value in ("username", "email", "domain"):
            self.assertIn(f'value="{value}"', html)
        self.assertIn('id="submit-btn"', html)
        self.assertIn("Запустить", html)
        self.assertIn('id="summary"', html)
        self.assertIn("http://127.0.0.1:8000/api/investigate", js)
        self.assertIn("analysis.summary", js)

    def test_popup_uses_dark_skyfall_theme(self):
        css = (EXT / "popup.css").read_text(encoding="utf-8")
        self.assertIn("--accent:", css)
        self.assertIn("--bg:", css)
        self.assertIn("#58a6ff", css)

    def test_extension_readme_has_installation_steps(self):
        readme = (EXT / "README.md").read_text(encoding="utf-8")
        self.assertIn("Load unpacked", readme)
        self.assertIn("Developer mode", readme)
        self.assertIn("chrome://extensions", readme)
        self.assertIn("http://127.0.0.1:8000", readme)


if __name__ == "__main__":
    unittest.main()
