# tools/emailrep.py — email reputation via emailrep.io.
#
# EmailRep returns a reputation score and a set of risk details for an email
# address. The API works without a key at a low anonymous rate limit; a key
# (EMAILREP_API_KEY) raises the limit.
#
# Documentation: https://emailrep.io/
#
# Public API:
#   check_emailrep(email) -> dict
#
# Normalised status is one of:
#   "malicious"  — blacklisted / malicious_activity is true;
#   "suspicious" — suspicious flag, low reputation, spam/breach signals;
#   "safe"       — medium/high reputation and no risk flags;
#   "unknown"    — no data, rate limit, network error, or invalid response.
#
# The function never raises: all failures are returned as an "unknown"
# result with a human-readable "error" field.

import re

import requests

import config
from logger import get_logger


logger = get_logger("tools.emailrep")

DEFAULT_USER_AGENT = "Skyfall-OSINT/0.3 (+https://github.com/Skyfall2710/Skyfall)"

_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _as_bool(value) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    return str(value).strip().lower() in {"1", "true", "yes", "y"}


def _classify(payload: dict) -> str:
    """Maps the EmailRep response to malicious / suspicious / safe / unknown."""
    details = payload.get("details")
    if not isinstance(details, dict):
        details = {}

    malicious_flags = (
        "malicious_activity",
        "malicious_activity_recent",
        "blacklisted",
    )
    if any(_as_bool(details.get(key)) for key in malicious_flags):
        return "malicious"

    reputation = str(payload.get("reputation") or "").strip().lower()
    suspicious = _as_bool(payload.get("suspicious"))
    suspicious_flags = (
        "spam",
        "credentials_leaked",
        "data_breach",
        "suspicious_tld",
        "disposable",
    )

    if suspicious or reputation == "low":
        return "suspicious"
    if any(_as_bool(details.get(key)) for key in suspicious_flags):
        return "suspicious"
    if reputation in {"high", "medium"}:
        return "safe"
    return "unknown"


def _risk_flags(details: dict) -> list:
    """Human-readable risk flags from EmailRep details."""
    if not isinstance(details, dict):
        return []

    labels = {
        "blacklisted": "blacklisted",
        "malicious_activity": "malicious_activity",
        "malicious_activity_recent": "malicious_activity_recent",
        "credentials_leaked": "credentials_leaked",
        "data_breach": "data_breach",
        "spam": "spam",
        "suspicious_tld": "suspicious_tld",
        "disposable": "disposable",
        "new_domain": "new_domain",
        "domain_exists": "domain_missing",
    }
    flags = []
    for key, label in labels.items():
        value = details.get(key)
        if key == "domain_exists":
            if value is False:
                flags.append(label)
        elif _as_bool(value):
            flags.append(label)
    return flags


def check_emailrep(email: str, timeout: int = None) -> dict:
    """
    Checks an email address against emailrep.io.

    Returns:
      {
        "email": "...",
        "reputation": "suspicious"|"malicious"|"safe"|"unknown",
        "status": same as reputation,
        "raw_reputation": "high"|"medium"|"low"|"none"|"",
        "suspicious": bool,
        "malicious": bool,
        "references": int,
        "risk_flags": [...],
        "details": {...},
        "error": None|"...",
        "http_status": 200|...
      }
    """
    email = str(email or "").strip()
    result = {
        "email": email,
        "reputation": "unknown",
        "status": "unknown",
        "raw_reputation": "",
        "suspicious": False,
        "malicious": False,
        "references": 0,
        "risk_flags": [],
        "details": {},
        "error": None,
        "http_status": None,
    }

    if not email:
        result["error"] = "Пустой email"
        return result
    if not _EMAIL_RE.match(email):
        result["error"] = "Некорректный email"
        return result

    url = f"{config.EMAILREP_URL}/{email}"
    headers = {
        "User-Agent": DEFAULT_USER_AGENT,
        "Accept": "application/json",
    }
    if config.EMAILREP_API_KEY:
        # EmailRep uses the `Key` header. Some compatible proxies accept
        # X-API-Key, but sending both can trigger CORS/preflight issues; the
        # documented header is enough.
        headers["Key"] = config.EMAILREP_API_KEY

    try:
        response = requests.get(
            url,
            headers=headers,
            timeout=max(1, int(timeout or config.EMAILREP_TIMEOUT or 1)),
        )
    except requests.RequestException as exc:
        logger.warning("EmailRep: сеть недоступна для %s: %s", email, exc)
        result["error"] = f"EmailRep: {exc}"
        return result

    result["http_status"] = response.status_code

    if response.status_code == 429:
        result["error"] = "EmailRep: превышен лимит запросов (429)"
        logger.warning("EmailRep: лимит запросов для %s", email)
        return result
    if response.status_code in {401, 403}:
        result["error"] = "EmailRep: требуется API-ключ (EMAILREP_API_KEY)"
        logger.warning("EmailRep: доступ запрещён для %s", email)
        return result
    if response.status_code == 404:
        result["error"] = "EmailRep: email не найден в базе"
        return result
    if response.status_code >= 400:
        result["error"] = f"EmailRep: HTTP {response.status_code}"
        logger.warning("EmailRep: HTTP %s для %s", response.status_code, email)
        return result

    try:
        payload = response.json()
    except ValueError as exc:
        result["error"] = f"EmailRep: некорректный JSON ({exc})"
        logger.warning("EmailRep: некорректный JSON для %s", email)
        return result

    if not isinstance(payload, dict):
        result["error"] = "EmailRep: неожиданный формат ответа"
        return result

    details = payload.get("details") if isinstance(payload.get("details"), dict) else {}
    status = _classify(payload)
    risk_flags = _risk_flags(details)

    try:
        references = int(payload.get("references") or 0)
    except (TypeError, ValueError):
        references = 0

    result.update({
        "email": str(payload.get("email") or email),
        "reputation": status,
        "status": status,
        "raw_reputation": str(payload.get("reputation") or "").lower(),
        "suspicious": status in {"suspicious", "malicious"},
        "malicious": status == "malicious",
        "references": references,
        "risk_flags": risk_flags,
        "details": details,
    })

    logger.info(
        "EmailRep: %s → %s (raw=%s, references=%s, flags=%s)",
        email, status, result["raw_reputation"], references,
        ",".join(risk_flags) or "none",
    )
    return result
