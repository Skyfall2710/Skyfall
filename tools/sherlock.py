# tools/sherlock.py — wrapper around Sherlock.
#
# Optional proxy rotation:
#   • config.USE_PROXY enables a tested proxy;
#   • Sherlock has a native --proxy option plus the HTTP(S)_PROXY env vars;
#   • if the proxy exits unsuccessfully, the call is retried directly once.

import re
import subprocess

import config
from logger import get_logger
from utils.proxy_manager import get_working_proxy, mask_proxy, proxy_env


logger = get_logger("tools.sherlock")

_TIMEOUT = 300


def _build_command(username: str, proxy: str = None) -> list:
    cmd = [
        "sherlock", username,
        "--print-found", "--no-color",
        "--timeout", "10",
    ]
    if proxy:
        cmd.extend(["--proxy", proxy])
    return cmd


def _parse_found(raw: str) -> list:
    found = []
    pattern = re.compile(r"\[\+\]\s+([^:]+):\s+(https?://\S+)")
    for line in raw.splitlines():
        match = pattern.search(line)
        if match:
            found.append({
                "site": match.group(1).strip(),
                "url": match.group(2).strip(),
            })
    return found


def _execute(username: str, proxy: str = None):
    cmd = _build_command(username, proxy)
    env = proxy_env(proxy) if proxy else None
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=_TIMEOUT,
        env=env,
    )


def run_sherlock(username: str) -> dict:
    logger.info("Запуск Sherlock: %s", username)

    proxy = None
    if config.USE_PROXY:
        try:
            proxy = get_working_proxy()
        except Exception as exc:
            logger.warning("Не удалось получить прокси для Sherlock: %s", exc)
        if proxy:
            logger.info("Sherlock через прокси %s", mask_proxy(proxy))
        else:
            logger.warning("Рабочий прокси не найден — Sherlock напрямую")

    attempts = [proxy, None] if proxy else [None]
    last_error = None

    for index, attempt in enumerate(attempts):
        using_proxy = bool(attempt)
        if index > 0:
            logger.warning(
                "Sherlock fallback на прямое соединение после прокси"
            )
        try:
            result = _execute(username, attempt)
        except FileNotFoundError:
            logger.warning("Sherlock не найден")
            return {"username": username, "found": [],
                    "error": "Sherlock не найден"}
        except subprocess.TimeoutExpired:
            if using_proxy and index + 1 < len(attempts):
                logger.warning("Sherlock timeout через прокси — пробуем напрямую")
                last_error = "Sherlock не успел"
                continue
            logger.warning("Sherlock timeout (%s сек)", _TIMEOUT)
            return {"username": username, "found": [],
                    "error": f"Sherlock не успел ({_TIMEOUT} сек)"}
        except Exception as exc:
            logger.error("Ошибка Sherlock: %s", exc, exc_info=True)
            if using_proxy and index + 1 < len(attempts):
                last_error = f"Sherlock: {exc}"
                continue
            return {"username": username, "found": [],
                    "error": f"Sherlock: {exc}"}

        raw = result.stdout or ""
        found = _parse_found(raw)

        if using_proxy and result.returncode != 0 and not found:
            logger.warning(
                "Sherlock через прокси завершился с кодом %s и без результатов — "
                "fallback на прямое соединение",
                result.returncode,
            )
            last_error = (
                (result.stderr or "").strip()[:300]
                or f"Sherlock exit code {result.returncode}"
            )
            continue

        logger.info("Sherlock завершен, найдено %s сайтов", len(found))
        if result.returncode != 0 and not found:
            logger.warning(
                "Sherlock код %s, stderr: %s",
                result.returncode, (result.stderr or "").strip()[:300],
            )
        return {"username": username, "found": found}

    if last_error:
        logger.warning("Sherlock не удался: %s", last_error)
        return {"username": username, "found": [], "error": last_error}
    return {"username": username, "found": []}
