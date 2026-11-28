# utils/proxy_manager.py — free proxy discovery, validation and rotation.
#
# The manager is intentionally defensive:
#   • free proxy lists are unreliable and often contain dead/stale entries;
#   • proxies are only candidates until test_proxy() succeeds;
#   • a working proxy is cached for a short TTL to avoid re-testing dozens of
#     endpoints on every tool invocation;
#   • credentials are never written to logs in clear text.
#
# Public API:
#   get_free_proxies()      -> list[str]  (syntactically valid candidates)
#   test_proxy(proxy)       -> bool       (liveness check via HTTP)
#   get_working_proxy()     -> str | None (random tested proxy)
#   proxy_env(proxy)        -> dict       (env vars for subprocess tools)
#   mock_proxy? no
#
# Formats accepted: ip:port, http://host:port, https://host:port,
# socks5://host:port, socks5h://host:port, user:pass@host:port.

import ipaddress
import os
import random
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlsplit

import requests

import config
from logger import get_logger


logger = get_logger("utils.proxy_manager")

DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64; rv:147.0) "
    "Gecko/20100101 Firefox/147.0"
)

_ALLOWED_SCHEMES = {"http", "https", "socks5", "socks5h", "socks4"}

# Public free-proxy sources. free-proxy-list.net is parsed as HTML; the rest
# are plain text feeds (proxifly and TheSpeedX are GitHub raw files).
_PROXY_SOURCES = (
    ("html", "https://free-proxy-list.net/"),
    ("text", "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt"),
    ("text", "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt"),
    ("text", "https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/all/data.txt"),
)

_PROXY_RE = re.compile(
    r"(?:(https?|socks5h?|socks4)://)?"
    r"((?:\d{1,3}\.){3}\d{1,3}):(\d{1,5})",
    re.IGNORECASE,
)
_HTML_IP_RE = re.compile(
    r'<td[^>]*class=["\']hd-ip["\'][^>]*>\s*([^<]+?)\s*</td>',
    re.IGNORECASE,
)

_FREE_CACHE = None
_FREE_CACHE_AT = 0.0
_WORKING_CACHE = []
_WORKING_CACHE_AT = 0.0
_LOCK = threading.Lock()


# ============================================================
# PARSING / NORMALISATION
# ============================================================

def _valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def normalize_proxy(value) -> str | None:
    """
    Returns a normalised proxy URL or None.

    Bare "ip:port" values are treated as HTTP proxies. URLs with a path or
    query are reduced to scheme://netloc (a proxy URL has no useful path).
    """
    text = str(value or "").strip()
    if not text or text.startswith("#"):
        return None
    if text.startswith("//"):
        text = "http:" + text
    if "://" not in text:
        text = "http://" + text

    try:
        parsed = urlsplit(text)
        scheme = (parsed.scheme or "").lower()
        host = parsed.hostname
        port = parsed.port
    except ValueError:
        return None

    if scheme not in _ALLOWED_SCHEMES or not host or not port:
        return None
    if not 1 <= int(port) <= 65535:
        return None

    # IPv4-shaped hosts must be valid addresses. Hostnames are accepted for
    # user-supplied proxies.
    if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host) and not _valid_ip(host):
        return None

    netloc = parsed.netloc
    return f"{scheme}://{netloc}"


def mask_proxy(proxy) -> str:
    """Hides the password in a proxy URL for logs."""
    text = str(proxy or "")
    return re.sub(r"(://[^:/@]+:)[^@]+@", r"\1***@", text)


def _extract_from_text(text: str) -> list:
    proxies = []
    for match in _PROXY_RE.finditer(text or ""):
        scheme = (match.group(1) or "http").lower()
        host = match.group(2)
        port = match.group(3)
        if not _valid_ip(host):
            continue
        proxy = normalize_proxy(f"{scheme}://{host}:{port}")
        if proxy:
            proxies.append(proxy)
    return proxies


def _extract_from_html(text: str) -> list:
    proxies = []
    for match in _HTML_IP_RE.finditer(text or ""):
        raw = match.group(1).strip()
        proxy = normalize_proxy(raw)
        if proxy:
            proxies.append(proxy)
    # Some mirrors render the table differently; a generic IP:port pass is a
    # safe fallback because every candidate is validated again by test_proxy().
    if not proxies:
        proxies = _extract_from_text(text)
    return proxies


def _fetch_source(kind: str, url: str) -> list:
    try:
        response = requests.get(
            url,
            timeout=max(3, int(config.PROXY_FETCH_TIMEOUT)),
            headers={"User-Agent": DEFAULT_USER_AGENT},
        )
        if response.status_code != 200:
            logger.debug("Прокси-источник %s: HTTP %s", url, response.status_code)
            return []
        text = response.text or ""
    except requests.RequestException as exc:
        logger.debug("Прокси-источник %s недоступен: %s", url, exc)
        return []

    if kind == "html":
        return _extract_from_html(text)
    return _extract_from_text(text)


# ============================================================
# PUBLIC API
# ============================================================

def get_free_proxies() -> list:
    """
    Fetches free proxy lists and returns deduplicated, syntactically valid
    candidates (HTTP/SOCKS5).

    Liveness is intentionally not checked here: testing hundreds of proxies
    would make this call very slow. Use get_working_proxy() for a tested
    proxy.
    """
    global _FREE_CACHE, _FREE_CACHE_AT

    with _LOCK:
        if _FREE_CACHE is not None and (
            time.monotonic() - _FREE_CACHE_AT
        ) < max(30, int(config.PROXY_LIST_TTL)):
            return list(_FREE_CACHE)

    found = []
    with ThreadPoolExecutor(max_workers=len(_PROXY_SOURCES)) as pool:
        futures = {
            pool.submit(_fetch_source, kind, url): url
            for kind, url in _PROXY_SOURCES
        }
        for future in as_completed(futures):
            try:
                found.extend(future.result() or [])
            except Exception as exc:
                logger.debug("Ошибка источника прокси: %s", exc)

    unique = []
    seen = set()
    for proxy in found:
        key = proxy.lower()
        if key in seen:
            continue
        seen.add(key)
        unique.append(proxy)
        if len(unique) >= max(1, int(config.PROXY_MAX_FREE)):
            break

    with _LOCK:
        _FREE_CACHE = list(unique)
        _FREE_CACHE_AT = time.monotonic()

    logger.info("Получено %s уникальных бесплатных прокси", len(unique))
    return list(unique)


def test_proxy(proxy, timeout: int = None) -> bool:
    """Checks whether a proxy can fetch PROXY_TEST_URL."""
    normalized = normalize_proxy(proxy)
    if not normalized:
        return False

    proxies = {"http": normalized, "https": normalized}
    try:
        response = requests.get(
            config.PROXY_TEST_URL,
            proxies=proxies,
            headers={
                "User-Agent": DEFAULT_USER_AGENT,
                "Accept": "application/json, text/plain, */*",
            },
            timeout=max(1, int(timeout or config.PROXY_TEST_TIMEOUT)),
        )
    except Exception as exc:
        logger.debug("Прокси %s не работает: %s", mask_proxy(normalized), exc)
        return False

    if response.status_code != 200:
        logger.debug(
            "Прокси %s вернул HTTP %s",
            mask_proxy(normalized), response.status_code,
        )
        return False
    if not (response.text or "").strip():
        logger.debug("Прокси %s вернул пустой ответ", mask_proxy(normalized))
        return False
    return True


def get_working_proxy() -> str | None:
    """
    Returns a random working proxy, or None when none can be found.

    User-supplied config.PROXY_LIST entries are tested first. Free-list
    candidates are then shuffled and tested concurrently up to
    PROXY_MAX_CANDIDATES. Working results are cached for PROXY_CACHE_TTL.
    """
    global _WORKING_CACHE, _WORKING_CACHE_AT

    with _LOCK:
        if _WORKING_CACHE and (
            time.monotonic() - _WORKING_CACHE_AT
        ) < max(10, int(config.PROXY_CACHE_TTL)):
            return random.choice(_WORKING_CACHE)

    custom = []
    for item in config.PROXY_LIST or []:
        normalized = normalize_proxy(item)
        if normalized and normalized not in custom:
            custom.append(normalized)

    # A user-provided proxy is a strong preference: try it before free lists.
    for proxy in custom:
        if test_proxy(proxy):
            logger.info("Используем пользовательский прокси %s", mask_proxy(proxy))
            with _LOCK:
                _WORKING_CACHE = [proxy]
                _WORKING_CACHE_AT = time.monotonic()
            return proxy
        logger.warning("Пользовательский прокси не работает: %s", mask_proxy(proxy))

    # Custom entries were already tested above; do not waste candidate slots
    # on them again. Free-list entries are the fallback pool.
    candidates = []
    for proxy in get_free_proxies():
        if proxy not in candidates:
            candidates.append(proxy)

    if not candidates:
        logger.warning("Не удалось получить список прокси")
        return None

    random.shuffle(candidates)
    candidates = candidates[: max(1, int(config.PROXY_MAX_CANDIDATES))]
    workers = max(1, min(int(config.PROXY_TEST_WORKERS), len(candidates)))

    working = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {
            pool.submit(test_proxy, proxy): proxy
            for proxy in candidates
        }
        for future in as_completed(futures):
            proxy = futures.get(future)
            try:
                if future.result():
                    working.append(proxy)
            except Exception:
                continue

    if not working:
        logger.warning("Среди %s прокси нет рабочих", len(candidates))
        return None

    with _LOCK:
        _WORKING_CACHE = list(working)
        _WORKING_CACHE_AT = time.monotonic()

    chosen = random.choice(working)
    logger.info(
        "Выбран рабочий прокси %s (из %s проверенных)",
        mask_proxy(chosen), len(candidates),
    )
    return chosen


def proxy_env(proxy) -> dict:
    """
    Returns a copy of os.environ with HTTP(S)/ALL_PROXY set.

    This is what subprocess-based tools (Holehe, Sherlock) receive. Upper-
    and lower-case variants are set for compatibility; NO_PROXY is removed so
    an inherited bypass list cannot silently disable the proxy.
    """
    env = os.environ.copy()
    normalized = normalize_proxy(proxy)
    if not normalized:
        return env

    for key in (
        "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
        "http_proxy", "https_proxy", "all_proxy",
    ):
        env[key] = normalized
    for key in ("NO_PROXY", "no_proxy"):
        env.pop(key, None)
    return env


def reset_proxy_cache() -> None:
    """Clears the free-list and working-proxy caches (useful for tests)."""
    global _FREE_CACHE, _FREE_CACHE_AT, _WORKING_CACHE, _WORKING_CACHE_AT
    with _LOCK:
        _FREE_CACHE = None
        _FREE_CACHE_AT = 0.0
        _WORKING_CACHE = []
        _WORKING_CACHE_AT = 0.0
