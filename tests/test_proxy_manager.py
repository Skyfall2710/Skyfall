# tests/test_proxy_manager.py — free proxy manager and tool fallbacks.

import subprocess
import unittest
from unittest import mock

import config
from utils import proxy_manager
from tools import holehe as holehe_module
from tools import sherlock as sherlock_module


class TestProxyParsing(unittest.TestCase):
    def test_normalizes_supported_formats(self):
        self.assertEqual(
            proxy_manager.normalize_proxy("1.2.3.4:8080"),
            "http://1.2.3.4:8080",
        )
        self.assertEqual(
            proxy_manager.normalize_proxy("socks5://1.2.3.4:1080"),
            "socks5://1.2.3.4:1080",
        )
        self.assertEqual(
            proxy_manager.normalize_proxy("http://user:pass@1.2.3.4:3128/path"),
            "http://user:pass@1.2.3.4:3128",
        )

    def test_rejects_invalid_values(self):
        for value in ("", "not-a-proxy", "1.2.3.999:8080", "http://host:0",
                      "ftp://1.2.3.4:21"):
            self.assertIsNone(proxy_manager.normalize_proxy(value), value)

    def test_masks_password(self):
        masked = proxy_manager.mask_proxy("http://user:secret@1.2.3.4:8080")
        self.assertNotIn("secret", masked)
        self.assertIn("***", masked)

    def test_extracts_from_text(self):
        text = "1.2.3.4:8080\nsocks5://5.6.7.8:1080\nbad line\n"
        proxies = proxy_manager._extract_from_text(text)
        self.assertEqual(proxies, ["http://1.2.3.4:8080", "socks5://5.6.7.8:1080"])

    def test_extracts_from_html(self):
        html = (
            "<table><tr><td class='hd-ip'>1.2.3.4:8080</td>"
            "<td>US</td></tr></table>"
        )
        self.assertEqual(
            proxy_manager._extract_from_html(html),
            ["http://1.2.3.4:8080"],
        )


class TestProxyChecks(unittest.TestCase):
    def setUp(self):
        proxy_manager.reset_proxy_cache()

    def tearDown(self):
        proxy_manager.reset_proxy_cache()

    def test_test_proxy_success(self):
        response = mock.Mock(status_code=200, text='{"origin": "1.2.3.4"}')
        with mock.patch.object(proxy_manager.requests, "get", return_value=response) as get:
            self.assertTrue(proxy_manager.test_proxy("1.2.3.4:8080"))
        self.assertEqual(
            get.call_args.kwargs["proxies"],
            {"http": "http://1.2.3.4:8080", "https": "http://1.2.3.4:8080"},
        )

    def test_test_proxy_failure(self):
        with mock.patch.object(
            proxy_manager.requests, "get", side_effect=proxy_manager.requests.RequestException("boom")
        ):
            self.assertFalse(proxy_manager.test_proxy("1.2.3.4:8080"))

    def test_custom_proxy_is_preferred(self):
        old_list = config.PROXY_LIST
        config.PROXY_LIST = ["http://custom:8080"]
        self.addCleanup(setattr, config, "PROXY_LIST", old_list)

        with mock.patch.object(proxy_manager, "test_proxy", return_value=True) as test:
            chosen = proxy_manager.get_working_proxy()

        self.assertEqual(chosen, "http://custom:8080")
        test.assert_called_once_with("http://custom:8080")

    def test_free_proxy_is_returned_when_custom_is_empty(self):
        old_list = config.PROXY_LIST
        config.PROXY_LIST = []
        self.addCleanup(setattr, config, "PROXY_LIST", old_list)

        with mock.patch.object(
            proxy_manager, "get_free_proxies",
            return_value=["http://1.2.3.4:8080", "socks5://5.6.7.8:1080"],
        ), mock.patch.object(proxy_manager, "test_proxy", return_value=True):
            chosen = proxy_manager.get_working_proxy()

        self.assertIn(chosen, ["http://1.2.3.4:8080", "socks5://5.6.7.8:1080"])

    def test_proxy_env_sets_and_clears_values(self):
        env = proxy_manager.proxy_env("socks5://1.2.3.4:1080")
        self.assertEqual(env["HTTP_PROXY"], "socks5://1.2.3.4:1080")
        self.assertEqual(env["HTTPS_PROXY"], "socks5://1.2.3.4:1080")
        self.assertEqual(env["ALL_PROXY"], "socks5://1.2.3.4:1080")
        self.assertNotIn("NO_PROXY", env)


class TestSherlockProxy(unittest.TestCase):
    def test_sherlock_uses_proxy_flag_and_env(self):
        old_use = config.USE_PROXY
        config.USE_PROXY = True
        self.addCleanup(setattr, config, "USE_PROXY", old_use)

        result = subprocess.CompletedProcess(
            args=[], returncode=0,
            stdout="[+] GitHub: https://github.com/alice\n", stderr="",
        )
        with mock.patch.object(
            sherlock_module, "get_working_proxy",
            return_value="socks5://1.2.3.4:1080",
        ), mock.patch.object(
            sherlock_module.subprocess, "run", return_value=result,
        ) as run:
            data = sherlock_module.run_sherlock("alice")

        self.assertEqual(len(data["found"]), 1)
        cmd = run.call_args.args[0]
        self.assertIn("--proxy", cmd)
        self.assertIn("socks5://1.2.3.4:1080", cmd)
        self.assertEqual(
            run.call_args.kwargs["env"]["HTTPS_PROXY"],
            "socks5://1.2.3.4:1080",
        )

    def test_sherlock_falls_back_to_direct(self):
        old_use = config.USE_PROXY
        config.USE_PROXY = True
        self.addCleanup(setattr, config, "USE_PROXY", old_use)

        failed = subprocess.CompletedProcess(
            args=[], returncode=1, stdout="", stderr="proxy error",
        )
        success = subprocess.CompletedProcess(
            args=[], returncode=0,
            stdout="[+] GitHub: https://github.com/alice\n", stderr="",
        )
        with mock.patch.object(
            sherlock_module, "get_working_proxy",
            return_value="http://1.2.3.4:8080",
        ), mock.patch.object(
            sherlock_module.subprocess, "run", side_effect=[failed, success],
        ) as run:
            data = sherlock_module.run_sherlock("alice")

        self.assertEqual(len(data["found"]), 1)
        self.assertEqual(run.call_count, 2)
        second_cmd = run.call_args_list[1].args[0]
        self.assertNotIn("--proxy", second_cmd)
        self.assertIsNone(run.call_args_list[1].kwargs["env"])


class TestHoleheProxy(unittest.TestCase):
    def test_holehe_uses_proxy_env(self):
        old_use = config.USE_PROXY
        config.USE_PROXY = True
        self.addCleanup(setattr, config, "USE_PROXY", old_use)

        result = subprocess.CompletedProcess(
            args=[], returncode=0,
            stdout="[+] github.com\n", stderr="",
        )
        with mock.patch.object(
            holehe_module, "get_working_proxy",
            return_value="socks5://1.2.3.4:1080",
        ), mock.patch.object(
            holehe_module.subprocess, "run", return_value=result,
        ) as run:
            data = holehe_module.run_holehe("a@example.com")

        self.assertEqual(data["found"][0]["site"], "github.com")
        self.assertEqual(
            run.call_args.kwargs["env"]["HTTP_PROXY"],
            "socks5://1.2.3.4:1080",
        )

    def test_holehe_falls_back_when_proxy_gets_rate_limited(self):
        old_use = config.USE_PROXY
        config.USE_PROXY = True
        self.addCleanup(setattr, config, "USE_PROXY", old_use)

        limited = subprocess.CompletedProcess(
            args=[], returncode=0, stdout="[x] github.com\n", stderr="",
        )
        success = subprocess.CompletedProcess(
            args=[], returncode=0, stdout="[+] github.com\n", stderr="",
        )
        with mock.patch.object(
            holehe_module, "get_working_proxy",
            return_value="http://1.2.3.4:8080",
        ), mock.patch.object(
            holehe_module.subprocess, "run", side_effect=[limited, success],
        ) as run:
            data = holehe_module.run_holehe("a@example.com")

        self.assertEqual(data["found"][0]["site"], "github.com")
        self.assertEqual(run.call_count, 2)
        self.assertIsNone(run.call_args_list[1].kwargs["env"])


if __name__ == "__main__":
    unittest.main()
