# tools/whatsmyname.py — username enumeration via the WhatsMyName dataset.
#
# WhatsMyName (WMN) is a community-maintained dataset of username-check
# definitions. Each entry in wmn-data.json describes:
#   • a URL template (`uri_check` with `{account}`),
#   • an optional `uri_pretty` profile URL,
#   • optional POST body + headers,
#   • the status code / marker string for "exists" and "not found".
#
# The official dataset URL is configured in config.WMN_DATA_URL. The file is
# downloaded lazily into config.WMN_DATA_PATH (output/wmn-data.json by default)
# and reused on subsequent runs. A user can also put a local wmn-data.json
# anywhere and point WMN_DATA_PATH to it.
#
# Public API:
#   run_wmn(username) -> list[dict]
#
# Each item:
#   {"site": "GitHub", "url": "https://github.com/user",
#    "category": "coding", "source": "whatsmyname"}
#
# The function follows the same "found sites" shape that the rest of Skyfall
# uses. It never raises: network/JSON errors are logged and produce [].

import json
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import quote

import requests

import config
from logger import get_logger


logger = get_logger("tools.whatsmyname")

DEFAULT_USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64; rv:147.0) "
    "Gecko/20100101 Firefox/147.0"
)

_DATA_LOCK = threading.Lock()
_SESSION_LOCAL = threading.local()
_DATA_CACHE = None


# ============================================================
# DATASET
# ============================================================

def _validate_sites(payload) -> list:
    """Extracts and lightly validates the `sites` array from WMN JSON."""
    if isinstance(payload, dict):
        raw_sites = payload.get("sites")
    elif isinstance(payload, list):
        raw_sites = payload
    else:
        raw_sites = None

    if not isinstance(raw_sites, list):
        return []

    sites = []
    for entry in raw_sites:
        if not isinstance(entry, dict):
            continue
        if not entry.get("name") or not entry.get("uri_check"):
            continue
        if entry.get("valid") is False:
            continue
        sites.append(entry)
    return sites


def _read_data_file(path: str) -> list:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            payload = json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        logger.warning("WhatsMyName: не удалось прочитать %s: %s", path, exc)
        return []
    return _validate_sites(payload)


def _write_data_file(path: str, payload) -> None:
    directory = os.path.dirname(os.path.abspath(path))
    try:
        os.makedirs(directory, exist_ok=True)
        tmp_path = path + ".tmp"
        with open(tmp_path, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False)
        os.replace(tmp_path, path)
    except OSError as exc:
        logger.warning("WhatsMyName: не удалось сохранить базу %s: %s", path, exc)


def _download_data(url: str, path: str) -> list:
    logger.info("WhatsMyName: загружаем базу %s", url)
    try:
        response = requests.get(
            url,
            timeout=30,
            headers={"User-Agent": DEFAULT_USER_AGENT},
        )
        response.raise_for_status()
        payload = response.json()
    except (requests.RequestException, ValueError) as exc:
        logger.warning("WhatsMyName: загрузка базы не удалась: %s", exc)
        return []

    sites = _validate_sites(payload)
    if sites:
        _write_data_file(path, payload)
        logger.info("WhatsMyName: база сохранена в %s (%s сайтов)", path, len(sites))
    else:
        logger.warning("WhatsMyName: загруженный JSON не содержит сайтов")
    return sites


def load_wmn_data(path: str = None, url: str = None, force: bool = False) -> list:
    """
    Loads the WMN site definitions.

    Priority:
      1. A readable local file at `path` (or config.WMN_DATA_PATH).
      2. Download from `url` (or config.WMN_DATA_URL) and cache it.
      3. Empty list if both fail.

    The result is cached in memory for the lifetime of the process.
    """
    global _DATA_CACHE

    path = path or config.WMN_DATA_PATH
    url = url or config.WMN_DATA_URL

    with _DATA_LOCK:
        if _DATA_CACHE is not None and not force:
            return list(_DATA_CACHE)

        sites = []
        if path and os.path.isfile(path):
            sites = _read_data_file(path)

        if not sites and url:
            sites = _download_data(url, path)

        _DATA_CACHE = sites
        if not sites:
            logger.warning(
                "WhatsMyName: база недоступна; проверка по нику пропущена. "
                "Укажите WMN_DATA_PATH или проверьте сеть."
            )
        return list(sites)


# ============================================================
# SITE CHECKING
# ============================================================

def _session() -> requests.Session:
    session = getattr(_SESSION_LOCAL, "session", None)
    if session is None:
        session = requests.Session()
        session.headers.update({"User-Agent": DEFAULT_USER_AGENT})
        _SESSION_LOCAL.session = session
    return session


def _clean_account(entry: dict, username: str) -> str:
    account = str(username or "").strip()
    for char in str(entry.get("strip_bad_char") or ""):
        account = account.replace(char, "")
    return account


def _prepare_url(template: str, account: str) -> str:
    """Plain string replacement — do not use str.format (POST bodies have braces)."""
    return str(template or "").replace("{account}", quote(account, safe=""))


def _prepare_body(template: str, account: str) -> str:
    # The account is inserted inside JSON in many WMN entries, so escape the
    # characters that could break the surrounding JSON string.
    safe_account = account.replace("\\", "\\\\").replace('"', '\\"')
    return str(template or "").replace("{account}", safe_account)


def _headers(entry: dict) -> dict:
    headers = {"User-Agent": DEFAULT_USER_AGENT}
    raw = entry.get("headers")
    if isinstance(raw, dict):
        for key, value in raw.items():
            if key and value is not None:
                headers[str(key)] = str(value)
    return headers


def _entry_is_supported(entry: dict) -> bool:
    """Skips entries that cannot produce a trustworthy result."""
    protection = entry.get("protection") or []
    if isinstance(protection, str):
        protection = [protection]
    protection = {str(item).lower() for item in protection}

    # A login wall cannot be checked anonymously.
    if "user-auth" in protection:
        return False
    if config.WMN_SKIP_PROTECTED and protection:
        return False
    return True


def _check_site(entry: dict, username: str, timeout: int) -> dict | None:
    """
    Checks one WMN entry.

    Returns a found-site dict or None. "Unknown" responses (blocked, changed
    site, rate limit) are deliberately treated as not found — the same
    conservative approach used by the WMN specification.
    """
    if not _entry_is_supported(entry):
        return None

    account = _clean_account(entry, username)
    if not account:
        return None

    uri_check = str(entry.get("uri_check") or "")
    if "{account}" not in uri_check and not entry.get("post_body"):
        return None

    check_url = _prepare_url(uri_check, account)
    pretty_template = entry.get("uri_pretty") or uri_check
    pretty_url = _prepare_url(pretty_template, account)

    post_body = entry.get("post_body")
    headers = _headers(entry)

    try:
        session = _session()
        if post_body:
            body = _prepare_body(post_body, account)
            response = session.post(
                check_url,
                data=body.encode("utf-8"),
                headers=headers,
                timeout=timeout,
                allow_redirects=False,
            )
        else:
            response = session.get(
                check_url,
                headers=headers,
                timeout=timeout,
                allow_redirects=False,
            )
    except requests.RequestException as exc:
        logger.debug("WhatsMyName: %s — %s", entry.get("name"), exc)
        return None

    status = response.status_code
    try:
        body_text = response.text or ""
    except (UnicodeDecodeError, LookupError):
        body_text = ""

    try:
        e_code = int(entry.get("e_code"))
        m_code = int(entry.get("m_code"))
    except (TypeError, ValueError):
        return None

    e_string = str(entry.get("e_string") or "")
    m_string = str(entry.get("m_string") or "")

    found = status == e_code and bool(e_string) and e_string in body_text
    not_found = status == m_code and bool(m_string) and m_string in body_text

    # Entries with an empty e_string are rare but valid: if the status code
    # matches and the explicit "missing" marker is not present, treat it as
    # found. This mirrors the WMN checker semantics.
    if not found and status == e_code and not e_string and not not_found:
        found = True

    if not found:
        return None

    return {
        "site": str(entry.get("name") or "?").strip(),
        "url": pretty_url,
        "category": str(entry.get("cat") or "").strip(),
        "source": "whatsmyname",
    }


# ============================================================
# PUBLIC API
# ============================================================

def run_wmn(username: str, sites: list = None, timeout: int = None) -> list:
    """
    Runs WhatsMyName checks for a username.

    Parameters
    ----------
    username:
        Username to search.
    sites:
        Optional pre-loaded WMN site definitions (used by tests and by
        callers that cache the dataset themselves).
    timeout:
        Per-request timeout in seconds (default: config.WMN_TIMEOUT).

    Returns
    -------
    list[dict]
        Found sites, deduplicated by URL:
        [{"site": "...", "url": "...", "category": "...", "source": "whatsmyname"}]
    """
    username = str(username or "").strip()
    if not username:
        return []

    if not config.WMN_ENABLED:
        logger.info("WhatsMyName отключён (WMN_ENABLED=False)")
        return []

    entries = list(sites) if isinstance(sites, list) else load_wmn_data()
    entries = [
        entry for entry in entries
        if isinstance(entry, dict)
        and entry.get("valid") is not False
        and _entry_is_supported(entry)
    ]
    if not entries:
        logger.warning("WhatsMyName: нет доступных сайтов для проверки")
        return []

    # Unprotected entries first: with WMN_MAX_SITES they are the most useful.
    entries.sort(key=lambda entry: (
        1 if entry.get("protection") else 0,
        str(entry.get("name") or "").lower(),
    ))
    if config.WMN_MAX_SITES > 0:
        entries = entries[:config.WMN_MAX_SITES]

    timeout = max(1, int(timeout or config.WMN_TIMEOUT or 1))
    workers = max(1, min(int(config.WMN_MAX_WORKERS or 1), len(entries)))

    logger.info(
        "WhatsMyName: проверяем %s сайтов для %s (workers=%s, timeout=%ss)",
        len(entries), username, workers, timeout,
    )
    started = time.monotonic()
    found = []

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {
            pool.submit(_check_site, entry, username, timeout): entry
            for entry in entries
        }
        for future in as_completed(futures):
            try:
                item = future.result()
            except Exception as exc:  # a single site must not kill the run
                entry = futures.get(future) or {}
                logger.debug(
                    "WhatsMyName: ошибка проверки %s: %s",
                    entry.get("name"), exc,
                )
                continue
            if item:
                found.append(item)

    # Deduplicate by URL, preserving the first (alphabetical) site name.
    unique = {}
    for item in found:
        url = str(item.get("url") or "").strip()
        if not url:
            continue
        unique.setdefault(url.lower().rstrip("/"), item)

    result = sorted(unique.values(), key=lambda item: item.get("site", "").lower())
    logger.info(
        "WhatsMyName завершён за %.1f сек: найдено %s профилей",
        time.monotonic() - started, len(result),
    )
    return result
