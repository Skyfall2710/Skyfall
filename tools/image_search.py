# tools/image_search.py — reverse image search.
#
# Primary provider: Yandex Images CBIR (Content-Based Image Retrieval).
# The undocumented but long-lived flow is:
#   1. POST the image to https://yandex.com/images/search with
#      rpt=imageview&format=json and the `upfile` field.
#   2. Yandex returns a cbirId (and sometimes a ready search URL).
#   3. GET the search URL and extract the "cbirSites" JSON block.
#
# Fallback: Google Lens (best effort). The public /v3/upload endpoint returns
# a redirect to a JS-rendered results page. Plain requests cannot execute that
# JS, so the module also uses Playwright if it is installed. Without Playwright
# the fallback simply returns no results; Yandex remains the primary provider.
#
# Public API:
#   reverse_image_search(image_path) -> list[str]
#   last_error() -> str | None
#
# The function never raises for network/provider errors: it logs the failure,
# stores it for the caller (last_error) and returns [].

import html
import json
import mimetypes
import os
import re
import threading
from urllib.parse import quote, urljoin, urlparse

import requests

import config
from logger import get_logger


logger = get_logger("tools.image_search")

DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64; rv:147.0) "
    "Gecko/20100101 Firefox/147.0"
)

# Yandex CBIR request block. The value is passed as the `request` query
# parameter and must be a JSON string.
_YANDEX_REQUEST = json.dumps({
    "blocks": [{"block": "b-page_type_search-by-image__link"}],
})

# Hosts that are never useful as "where this image appears" results.
_EXCLUDED_HOST_PARTS = (
    "yandex.",
    "yandex.ru",
    "yandex.com",
    "yastatic.net",
    "avatars.mds.yandex.net",
    "google.",
    "gstatic.com",
    "googleusercontent.com",
)

_STATE = threading.local()


def last_error() -> str | None:
    """Last provider error for the current thread (None if successful)."""
    return getattr(_STATE, "error", None)


def _headers() -> dict:
    return {
        "User-Agent": DEFAULT_USER_AGENT,
        "Accept-Language": "en-US,en;q=0.9,ru;q=0.8",
    }


def _read_image(image_path: str) -> tuple:
    path = os.path.abspath(str(image_path or ""))
    if not os.path.isfile(path):
        raise ValueError("Файл изображения не найден")
    size = os.path.getsize(path)
    if size <= 0:
        raise ValueError("Файл изображения пуст")
    if size > int(config.IMAGE_SEARCH_MAX_BYTES):
        raise ValueError(
            f"Файл слишком большой: {size} байт "
            f"(лимит {config.IMAGE_SEARCH_MAX_BYTES})"
        )
    with open(path, "rb") as handle:
        data = handle.read()
    mime = mimetypes.guess_type(path)[0] or "application/octet-stream"
    return data, mime, os.path.basename(path)


# ============================================================
# URL HELPERS
# ============================================================

def _clean_url(value) -> str | None:
    """Returns a usable external URL or None."""
    if not isinstance(value, str):
        return None
    url = html.unescape(value).strip()
    if url.startswith("//"):
        url = "https:" + url
    if not url.lower().startswith(("http://", "https://")):
        return None

    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if not host:
        return None
    if any(part in host for part in _EXCLUDED_HOST_PARTS):
        return None
    return url


def _dedupe(urls: list, limit: int) -> list:
    seen = set()
    result = []
    for url in urls:
        clean = _clean_url(url)
        if not clean:
            continue
        key = clean.split("#", 1)[0].strip().lower().rstrip("/")
        if key in seen:
            continue
        seen.add(key)
        result.append(clean)
        if len(result) >= max(1, int(limit)):
            break
    return result


# ============================================================
# YANDEX
# ============================================================

def _extract_json_object(text: str, key: str) -> dict | None:
    """
    Extracts a JSON object following `"key":` from an HTML page.

    Yandex embeds its state as HTML-escaped JSON. We locate the key, find the
    opening brace and walk it with a string-aware brace counter. This avoids a
    dependency on BeautifulSoup/lxml and handles escaped quotes.
    """
    needle = f'"{key}"'
    search_from = 0
    while True:
        index = text.find(needle, search_from)
        if index == -1:
            return None

        start = text.find("{", index + len(needle))
        if start == -1:
            return None

        depth = 0
        in_string = False
        escaped = False
        for position in range(start, len(text)):
            char = text[position]
            if in_string:
                if escaped:
                    escaped = False
                elif char == "\\":
                    escaped = True
                elif char == '"':
                    in_string = False
                continue

            if char == '"':
                in_string = True
            elif char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    fragment = text[start:position + 1]
                    try:
                        parsed = json.loads(fragment)
                    except json.JSONDecodeError:
                        break
                    if isinstance(parsed, dict) and isinstance(parsed.get("sites"), list):
                        return parsed
                    break

        search_from = index + 1


def _parse_yandex_html(raw: str) -> list:
    text = html.unescape(raw or "")

    for key in ("cbirSites", "cbirSitesList"):
        payload = _extract_json_object(text, key)
        if not payload:
            continue
        sites = payload.get("sites")
        if not isinstance(sites, list):
            continue
        urls = []
        for site in sites:
            if isinstance(site, dict):
                urls.append(site.get("url"))
        cleaned = _dedupe(urls, config.IMAGE_SEARCH_MAX_RESULTS)
        if cleaned:
            return cleaned

    # Fallback for markup changes: the CbirSites section renders item links
    # as regular anchors even when the JSON block is missing.
    urls = re.findall(
        r'class="[^"]*CbirSites-ItemTitle[^"]*"[^>]*href="([^"]+)"',
        text,
        flags=re.IGNORECASE,
    )
    return _dedupe(urls, config.IMAGE_SEARCH_MAX_RESULTS)


def _yandex_reverse(image_path: str) -> list:
    data, mime, filename = _read_image(image_path)

    params = {
        "rpt": "imageview",
        "format": "json",
        "request": _YANDEX_REQUEST,
    }
    upload = requests.post(
        config.YANDEX_IMAGE_SEARCH_URL,
        params=params,
        files={"upfile": (filename, data, mime)},
        headers=_headers(),
        timeout=max(5, int(config.IMAGE_SEARCH_TIMEOUT)),
    )
    if upload.status_code >= 400:
        raise RuntimeError(f"Yandex upload HTTP {upload.status_code}")

    try:
        payload = upload.json()
    except ValueError as exc:
        raise RuntimeError("Yandex вернул не JSON (возможно, капча)") from exc

    params_block = {}
    blocks = payload.get("blocks")
    if isinstance(blocks, list) and blocks:
        first = blocks[0]
        if isinstance(first, dict) and isinstance(first.get("params"), dict):
            params_block = first["params"]

    search_url = params_block.get("url")
    cbir_id = params_block.get("cbirId") or params_block.get("cbir_id")
    original_url = (
        params_block.get("originalImageUrl")
        or params_block.get("original_image_url")
    )

    if not search_url:
        if cbir_id:
            search_url = (
                "https://yandex.com/images/search?rpt=imageview"
                f"&cbir_id={quote(str(cbir_id), safe='')}"
            )
        elif original_url:
            search_url = (
                "https://yandex.com/images/search?rpt=imageview"
                f"&url={quote(str(original_url), safe='')}"
            )
        else:
            raise RuntimeError("Yandex не вернул cbirId/URL результата")

    search_url = html.unescape(str(search_url))
    if search_url.startswith("/"):
        search_url = urljoin("https://yandex.com", search_url)
    if "cbir_page=" not in search_url:
        search_url += ("&" if "?" in search_url else "?") + "cbir_page=sites"

    page = requests.get(
        search_url,
        headers=_headers(),
        timeout=max(5, int(config.IMAGE_SEARCH_TIMEOUT)),
        allow_redirects=True,
    )
    if page.status_code >= 400:
        raise RuntimeError(f"Yandex results HTTP {page.status_code}")

    urls = _parse_yandex_html(page.text)
    logger.info("Yandex reverse image: найдено %s URL", len(urls))
    return urls


# ============================================================
# GOOGLE LENS (best-effort fallback)
# ============================================================

def _google_lens_requests(image_path: str) -> list:
    """
    Uploads the image to Lens and parses whatever external links are visible
    in the returned HTML. Lens is JS-heavy, so this often returns [].
    """
    data, mime, filename = _read_image(image_path)
    response = requests.post(
        config.GOOGLE_LENS_UPLOAD_URL,
        files={"encoded_image": (filename, data, mime)},
        headers=_headers(),
        timeout=max(5, int(config.IMAGE_SEARCH_TIMEOUT)),
        allow_redirects=False,
    )
    if response.status_code not in {301, 302, 303, 307, 308}:
        raise RuntimeError(f"Google Lens HTTP {response.status_code}")

    location = response.headers.get("Location")
    if not location:
        raise RuntimeError("Google Lens не вернул redirect")

    page = requests.get(
        location,
        headers=_headers(),
        timeout=max(5, int(config.IMAGE_SEARCH_TIMEOUT)),
        allow_redirects=True,
    )
    if page.status_code >= 400:
        raise RuntimeError(f"Google Lens results HTTP {page.status_code}")

    urls = re.findall(r'href="(https?://[^"]+)"', page.text)
    return _dedupe(urls, config.IMAGE_SEARCH_MAX_RESULTS)


def _google_lens_playwright(image_path: str) -> list:
    """
    Optional Playwright path for the JS-rendered Lens results page.

    Playwright is not a hard dependency: if it (or its browser) is missing,
    the fallback returns [] and the caller keeps the Yandex result/error.
    """
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        logger.info(
            "Google Lens fallback: Playwright не установлен; "
            "используется только Yandex"
        )
        return []

    timeout_ms = max(5000, int(config.IMAGE_SEARCH_TIMEOUT) * 1000)
    hrefs = []
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            page = browser.new_page(
                user_agent=DEFAULT_USER_AGENT,
                locale="en-US",
            )
            try:
                page.goto(
                    "https://lens.google.com/",
                    wait_until="domcontentloaded",
                    timeout=timeout_ms,
                )
                file_input = page.locator("input[type=file]").first
                file_input.set_input_files(image_path, timeout=timeout_ms)
                page.wait_for_timeout(5000)
                hrefs = page.eval_on_selector_all(
                    "a[href]",
                    "els => els.map(e => e.href)",
                )
            finally:
                browser.close()
    except Exception as exc:
        logger.warning("Google Lens Playwright fallback не удался: %s", exc)
        return []

    return _dedupe(hrefs, config.IMAGE_SEARCH_MAX_RESULTS)


def _google_lens_reverse(image_path: str) -> list:
    try:
        urls = _google_lens_requests(image_path)
        if urls:
            logger.info("Google Lens reverse image: найдено %s URL", len(urls))
            return urls
    except Exception as exc:
        logger.info("Google Lens (requests) не дал результата: %s", exc)

    urls = _google_lens_playwright(image_path)
    if urls:
        logger.info("Google Lens (Playwright): найдено %s URL", len(urls))
    return urls


# ============================================================
# PUBLIC API
# ============================================================

def reverse_image_search(image_path: str) -> list:
    """
    Finds pages where the given image appears.

    Returns a deduplicated list of external URLs. On provider failure the
    list is empty and `last_error()` contains a human-readable explanation.
    """
    _STATE.error = None

    if not config.IMAGE_SEARCH_ENABLED:
        _STATE.error = "Обратный поиск изображений отключён (IMAGE_SEARCH_ENABLED=0)"
        return []

    try:
        _read_image(image_path)
    except (OSError, ValueError) as exc:
        _STATE.error = str(exc)
        logger.warning("Reverse image: %s", exc)
        return []

    provider = config.IMAGE_SEARCH_PROVIDER
    urls = []
    errors = []
    yandex_ok = False

    if provider in {"auto", "yandex"}:
        try:
            urls = _yandex_reverse(image_path)
            yandex_ok = True
        except Exception as exc:
            errors.append(f"Yandex: {exc}")
            logger.warning("Yandex reverse image не удался: %s", exc)

    if not urls and provider in {"auto", "google"}:
        try:
            urls = _google_lens_reverse(image_path)
        except Exception as exc:
            errors.append(f"Google Lens: {exc}")
            logger.warning("Google Lens reverse image не удался: %s", exc)

    urls = _dedupe(urls, config.IMAGE_SEARCH_MAX_RESULTS)

    if not urls:
        if errors and not yandex_ok:
            _STATE.error = "; ".join(errors)
        logger.info("Reverse image: совпадений не найдено")
    else:
        logger.info("Reverse image: найдено %s URL", len(urls))

    return urls
