# tools/dork_runner.py — runs AI-generated search queries (Google Dorks).
#
# Search backend: DuckDuckGo via `ddgs` (the successor to the
# `duckduckgo_search` package). DuckDuckGo is used instead of scraping Google
# to reduce the chance of CAPTCHA/ban. The old `duckduckgo_search` import is
# kept as a compatibility fallback.
#
# Public API:
#   run_dorks(dorks_list) -> list[dict]
#
# Each result:
#   {"title": "...", "url": "...", "snippet": "...", "dork": "..."}
#
# Only the top `DORK_MAX_RESULTS` unique URLs are returned. Queries are run
# sequentially with a delay so a single investigation does not hammer the
# search provider.

import time

import config
from logger import get_logger


logger = get_logger("tools.dork_runner")

_LAST_ERROR = None


def last_error() -> str | None:
    """Last runner error (None if the last run completed normally)."""
    return _LAST_ERROR


def _load_ddgs():
    """Imports ddgs, falling back to the old duckduckgo_search package."""
    try:
        from ddgs import DDGS
        return DDGS
    except ImportError:
        pass
    try:
        from duckduckgo_search import DDGS
        return DDGS
    except ImportError:
        return None


def _clean_dorks(dorks_list) -> list:
    cleaned = []
    seen = set()
    for item in dorks_list or []:
        if isinstance(item, dict):
            item = item.get("dork") or item.get("query") or ""
        text = str(item or "").strip()
        if not text:
            continue
        key = text.lower()
        if key in seen:
            continue
        seen.add(key)
        cleaned.append(text[:500])
    return cleaned


def _normalize_result(item: dict, dork: str) -> dict | None:
    if not isinstance(item, dict):
        return None
    url = (
        item.get("href") or item.get("url") or item.get("link")
        or item.get("first_url") or ""
    )
    url = str(url or "").strip()
    if not url.lower().startswith(("http://", "https://")):
        return None

    title = str(item.get("title") or item.get("name") or "").strip()
    snippet = str(
        item.get("body") or item.get("snippet") or item.get("description") or ""
    ).strip()
    return {
        "title": title[:500],
        "url": url[:2000],
        "snippet": snippet[:1000],
        "dork": dork[:500],
    }


def _run_query(client, dork: str, limit: int) -> list:
    """Calls DDGS.text with compatibility for argument/signature changes."""
    try:
        results = client.text(
            dork,
            region="wt-wt",
            safesearch="off",
            max_results=limit,
        )
    except TypeError:
        results = client.text(dork, max_results=limit)
    if results is None:
        return []
    return list(results)


def run_dorks(dorks_list) -> list:
    """
    Executes a list of search queries and returns top unique results.

    Parameters
    ----------
    dorks_list:
        List of query strings (or dicts with a "dork"/"query" key).

    Returns
    -------
    list[dict]
        Up to config.DORK_MAX_RESULTS results with title/url/snippet/dork.
    """
    global _LAST_ERROR
    _LAST_ERROR = None

    if not config.DORKS_ENABLED:
        _LAST_ERROR = "AI Dorking отключён (DORKS_ENABLED=0)"
        return []

    dorks = _clean_dorks(dorks_list)
    if not dorks:
        return []

    ddgs_class = _load_ddgs()
    if ddgs_class is None:
        _LAST_ERROR = (
            "Не установлен ddgs/duckduckgo_search. "
            "Установите: pip install ddgs"
        )
        logger.warning(_LAST_ERROR)
        return []

    max_total = max(1, int(config.DORK_MAX_RESULTS))
    per_query = max(1, int(config.DORK_RESULTS_PER_QUERY))
    delay = max(0.0, float(config.DORK_SEARCH_DELAY))

    results = []
    seen_urls = set()
    errors = []

    client = ddgs_class()
    try:
        for index, dork in enumerate(dorks):
            if len(results) >= max_total:
                break
            try:
                raw_results = _run_query(client, dork, per_query)
            except Exception as exc:
                errors.append(f"{dork}: {exc}")
                logger.warning("Dork '%s' не выполнен: %s", dork, exc)
                continue

            for item in raw_results:
                normalized = _normalize_result(item, dork)
                if not normalized:
                    continue
                key = normalized["url"].lower().rstrip("/")
                if key in seen_urls:
                    continue
                seen_urls.add(key)
                results.append(normalized)
                if len(results) >= max_total:
                    break

            if delay and index < len(dorks) - 1 and len(results) < max_total:
                time.sleep(delay)
    finally:
        close = getattr(client, "close", None)
        if callable(close):
            try:
                close()
            except Exception:
                pass

    if not results and errors:
        _LAST_ERROR = "; ".join(errors)[:1000]
    logger.info(
        "AI Dorking: запросов=%s, результатов=%s, ошибок=%s",
        len(dorks), len(results), len(errors),
    )
    return results
