# tests/test_installer.py — checks for the interactive setup.py installer.

import importlib.util
import subprocess
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parent.parent
SPEC = importlib.util.spec_from_file_location("skyfall_setup", ROOT / "setup.py")
setup = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(setup)


class TestOsDetection(unittest.TestCase):
    def test_macos(self):
        with mock.patch.object(setup.platform, "system", return_value="Darwin"):
            info = setup.detect_os()
        self.assertEqual(info["family"], "macos")

    def test_windows(self):
        with mock.patch.object(setup.platform, "system", return_value="Windows"):
            info = setup.detect_os()
        self.assertEqual(info["family"], "windows")

    def test_debian(self):
        release = 'ID=ubuntu\nID_LIKE=debian\nPRETTY_NAME="Ubuntu 24.04"\n'
        with mock.patch.object(setup.platform, "system", return_value="Linux"), \
             mock.patch.object(setup, "_read_os_release", return_value=release):
            info = setup.detect_os()
        self.assertEqual(info["family"], "debian")
        self.assertIn("Ubuntu", info["name"])

    def test_arch(self):
        release = 'ID=arch\nPRETTY_NAME="Arch Linux"\n'
        with mock.patch.object(setup.platform, "system", return_value="Linux"), \
             mock.patch.object(setup, "_read_os_release", return_value=release):
            info = setup.detect_os()
        self.assertEqual(info["family"], "arch")


class TestMenuAndCommands(unittest.TestCase):
    def test_parse_menu_choice(self):
        self.assertEqual(setup.parse_menu_choice(""), {1})
        self.assertEqual(setup.parse_menu_choice("all"), {1, 2, 3, 4, 5})
        self.assertEqual(setup.parse_menu_choice("2, 4"), {1, 2, 4})
        self.assertEqual(setup.parse_menu_choice("2"), {1, 2})

    def test_display_command_quotes_arguments(self):
        shown = setup.display_command(["sudo", "apt", "install", "a b"])
        self.assertIn("sudo apt install", shown)
        self.assertIn("'a b'", shown)

    def test_run_command_prints_before_execution(self):
        completed = subprocess.CompletedProcess(args=["echo"], returncode=0,
                                                stdout="ok", stderr="")
        with mock.patch.object(setup.subprocess, "run", return_value=completed) as run, \
             mock.patch("builtins.print") as printed:
            result = setup.run_command(["echo", "hello"])
        self.assertEqual(result.returncode, 0)
        self.assertTrue(run.called)
        self.assertTrue(any(
            "Running" in str(call.args[0]) for call in printed.call_args_list
        ))

    def test_missing_command_is_handled(self):
        with mock.patch.object(
            setup.subprocess, "run", side_effect=FileNotFoundError("nope")
        ), mock.patch("builtins.print"):
            result = setup.run_command(["missing-binary"])
        self.assertEqual(result.returncode, 127)

    def test_find_binary_uses_which(self):
        with mock.patch.object(setup.shutil, "which", return_value="/usr/bin/x"):
            self.assertEqual(setup.find_binary("x"), "/usr/bin/x")




class TestLocalization(unittest.TestCase):
    def setUp(self):
        self._old_lang = setup.LANG
        self.addCleanup(setattr, setup, "LANG", self._old_lang)

    def test_explicit_lang_skips_prompt(self):
        with mock.patch("builtins.input", side_effect=AssertionError("prompted")):
            selected = setup.select_language(["--lang", "ru"])
        self.assertEqual(selected, "ru")
        self.assertEqual(setup.LANG, "ru")

    def test_osint_lang_skips_prompt(self):
        with mock.patch.dict(setup.os.environ, {"OSINT_LANG": "en"}), \
             mock.patch("builtins.input", side_effect=AssertionError("prompted")):
            selected = setup.select_language([])
        self.assertEqual(selected, "en")

    def test_interactive_prompt(self):
        with mock.patch.object(setup, "_system_language", return_value="ru"), \
             mock.patch("builtins.input", return_value="en") as ask:
            selected = setup.select_language([])
        self.assertEqual(selected, "en")
        self.assertIn("Choose language", ask.call_args.args[0])

    def test_invalid_then_valid_language(self):
        with mock.patch.object(setup, "_system_language", return_value="en"), \
             mock.patch("builtins.input", side_effect=["xx", "ru"]), \
             mock.patch("builtins.print"):
            selected = setup.select_language([])
        self.assertEqual(selected, "ru")

    def test_command_text_stays_english(self):
        setup.LANG = "ru"
        rendered = setup.t("run.command", command="sudo apt install -y pipx")
        self.assertIn("Выполняю:", rendered)
        self.assertIn("sudo apt install -y pipx", rendered)

    def test_all_static_translation_keys_exist(self):
        import re
        source = (ROOT / "setup.py").read_text(encoding="utf-8")
        keys = set(re.findall(r'(?<![A-Za-z_])t\("([^"]+)"', source))
        self.assertTrue(keys)
        for key in keys:
            self.assertIn(key, setup.MESSAGES["en"], key)
            self.assertIn(key, setup.MESSAGES["ru"], key)

    def test_dynamic_menu_keys_exist(self):
        for index in range(1, 6):
            self.assertIn(f"menu.{index}", setup.MESSAGES["en"])
            self.assertIn(f"menu.{index}", setup.MESSAGES["ru"])


class TestInstallerHelpers(unittest.TestCase):
    def test_python_dependencies_command(self):
        old_prefix = setup.sys.prefix
        old_base = setup.sys.base_prefix
        try:
            setup.sys.prefix = "/tmp/venv"
            setup.sys.base_prefix = "/usr"
            with mock.patch.object(
                setup, "run_command",
                return_value=subprocess.CompletedProcess([], 0, "", ""),
            ) as run, mock.patch("builtins.print"):
                python, ok = setup.ensure_python_deps()
        finally:
            setup.sys.prefix = old_prefix
            setup.sys.base_prefix = old_base

        self.assertTrue(ok)
        self.assertTrue(any(
            "-r" in call.args[0] for call in run.call_args_list
        ))

    def test_report_mentions_diablinda_fallback(self):
        with mock.patch.object(setup, "find_pipx", return_value=["pipx"]), \
             mock.patch.object(setup, "find_theharvester", return_value="/x"), \
             mock.patch.object(setup, "find_binary", side_effect=lambda name: (
                 None if name == "diablinda" else "/x"
             )), \
             mock.patch("builtins.print") as printed:
            setup.print_report(True)

        text = "\n".join(str(call.args[0]) for call in printed.call_args_list)
        self.assertIn("Diablinda", text)
        self.assertIn("Holehe", text)

    def test_readme_uses_setup_py(self):
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("python setup.py", readme)


if __name__ == "__main__":
    unittest.main()
