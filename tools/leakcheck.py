# tools/leakcheck.py — email leak check via Hudson Rock's free Cavalier API.
#
# Hudson Rock's free endpoint returns infostealer log records for an email
# (masked credentials, compromised date, machine/OS context). This module
# normalises the response to a compact list:
#
#   [{"service": "DESKTOP-ABC", "year": 2024, "date": "...",
#     "source": "Hudson Rock", ...}]
#
# Public API:
#   check_leaks(email) -> list[dict]
#   last_error() -> str | None
#
# The function never raises: network/API errors produce [] and are logged.

import re

import requests

import config
from logger import get_logger


logger = get_logger("tools.leakcheck")

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_YEAR_RE = re.compile(r"(19|20)\d{2}")
_LAST_ERROR = None


def last_error() -> str | None:
    return _LAST_ERROR


def _as_text(value) -> str:
    return str(value or "").strip()


def _extract_year(item: dict) -> int | None:
    explicit = item.get("year")
    try:
        year = int(explicit)
        if 1900 <= year <= 2100:
            return year
    except (TypeError, ValueError):
        pass

    for key in ("date_compromised", "date", "breach_date", "compromised_at"):
        match = _YEAR_RE.search(_as_text(item.get(key)))
        if match:
            return int(match.group(0))
    return None


def _service_name(item: dict) -> str:
    for key in ("service", "name", "domain", "breach_name", "computer_name"):
        value = _as_text(item.get(key))
        if value and value.lower() not in {"not found", "none", "null"}:
            return value
    os_name = _as_text(item.get("operating_system"))
    if os_name and os_name.lower() not in {"not found", "none", "null"}:
        return f"Infostealer log ({os_name})"
    return "Hudson Rock (infostealer)"


def check_leaks(email: str) -> list:
    """
    Checks an email in Hudson Rock's free infostealer index.

    Returns a list of leak records with at least `service` and `year`.
    """
    global _LAST_ERROR
    _LAST_ERROR = None

    email = _as_text(email).lower()
    if not email or not _EMAIL_RE.match(email):
        _LAST_ERROR = "Некорректный email"
        return []
    if not config.LEAKCHECK_ENABLED:
        _LAST_ERROR = "Проверка утечек отключена (LEAKCHECK_ENABLED=0)"
        return []

    try:
        response = requests.get(
            config.HUDSONROCK_EMAIL_URL,
            params={"email": email},
            timeout=max(3, int(config.LEAKCHECK_TIMEOUT)),
            headers={
                "User-Agent": "Skyfall-OSINT/0.3",
                "Accept": "application/json",
            },
        )
    except requests.RequestException as exc:
        _LAST_ERROR = f"Hudson Rock: {exc}"
        logger.warning("Leakcheck: сеть недоступна для %s: %s", email, exc)
        return []

    if response.status_code == 429:
        _LAST_ERROR = "Hudson Rock: превышен лимит запросов (429)"
        logger.warning("Leakcheck: rate limit для %s", email)
        return []
    if response.status_code >= 400:
        _LAST_ERROR = f"Hudson Rock: HTTP {response.status_code}"
        logger.warning("Leakcheck: HTTP %s для %s", response.status_code, email)
        return []

    try:
        payload = response.json()
    except ValueError as exc:
        _LAST_ERROR = f"Hudson Rock: некорректный JSON ({exc})"
        logger.warning("Leakcheck: некорректный JSON для %s", email)
        return []

    if not isinstance(payload, dict):
        _LAST_ERROR = "Hudson Rock: неожиданный формат ответа"
        return []

    raw_items = (
        payload.get("stealers")
        or payload.get("breaches")
        or payload.get("leaks")
        or payload.get("data")
        or []
    )
    if isinstance(raw_items, dict):
        raw_items = (
            raw_items.get("stealers")
            or raw_items.get("breaches")
            or raw_items.get("leaks")
            or []
        )
    if not isinstance(raw_items, list):
        raw_items = []

    leaks = []
    seen = set()
    for item in raw_items[:100]:
        if not isinstance(item, dict):
            continue
        service = _service_name(item)
        year = _extract_year(item)
        date = (
            _as_text(item.get("date_compromised"))
            or _as_text(item.get("date"))
            or _as_text(item.get("breach_date"))
        )
        key = (service.lower(), year, date)
        if key in seen:
            continue
        seen.add(key)

        record = {
            "service": service,
            "year": year,
            "date": date or None,
            "source": "Hudson Rock",
        }
        for extra_key in ("operating_system", "computer_name", "malware_path"):
            value = _as_text(item.get(extra_key))
            if value and value.lower() not in {"not found", "none", "null"}:
                record[extra_key] = value
        leaks.append(record)

    logger.info("Leakcheck: %s — найдено %s записей", email, len(leaks))
    return leaks
