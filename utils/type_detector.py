# utils/type_detector.py — automatic input type detection for batch mode.
#
# Public API:
#   detect_input_type(value) -> "email" | "username" | "domain" | "unknown"
#   normalize_input(value)   -> (type, cleaned_value)
#   clean_value(value, type)  -> cleaned value for a forced type
#
# Rules (in order):
#   • email: contains @ and a dot in the domain part;
#   • username: t.me/... or @name;
#   • username: [A-Za-z0-9_]{3,30};
#   • URL: http(s)://... -> domain from the hostname;
#   • domain: contains a dot and no @;
#   • otherwise unknown (logged and skipped by batch callers).

import re
from urllib.parse import urlsplit

from logger import get_logger


logger = get_logger("utils.type_detector")

_EMAIL_RE = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+"
    r"@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)
_USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,30}$")
_TELEGRAM_RE = re.compile(
    r"^(?:https?://)?(?:www\.)?(?:t|telegram)\.me/"
    r"([A-Za-z0-9_]{3,30})/?$",
    re.IGNORECASE,
)
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z]{2,63}$"
)


def _strip_domain(value: str) -> str | None:
    """Extracts a hostname from a domain/URL, removing www and path/port."""
    text = str(value or "").strip()
    if not text or any(char.isspace() for char in text):
        return None
    candidate = text if "://" in text else "//" + text
    try:
        host = urlsplit(candidate).hostname
    except ValueError:
        return None
    if not host:
        return None
    host = host.strip().lower().rstrip(".")
    if host.startswith("www."):
        host = host[4:]
    return host if _DOMAIN_RE.fullmatch(host) else None


def clean_value(value: str, input_type: str) -> str:
    """Cleans a value for a known/forced type."""
    text = str(value or "").strip()
    if not text:
        return ""

    if input_type == "email":
        return text.lower()

    if input_type == "username":
        match = _TELEGRAM_RE.match(text)
        if match:
            return match.group(1)
        if text.startswith("@"):
            return text[1:].strip()
        return text

    if input_type == "domain":
        host = _strip_domain(text)
        return host or text.lower()

    return text


def normalize_input(value: str) -> tuple[str, str]:
    """Detects the type and returns (type, cleaned_value)."""
    text = str(value or "").strip()
    if not text:
        logger.warning("Пустая строка — тип не определён")
        return "unknown", ""

    # 1. Email
    if _EMAIL_RE.fullmatch(text):
        return "email", text.lower()

    # 2. Telegram links and @username
    telegram = _TELEGRAM_RE.match(text)
    if telegram:
        return "username", telegram.group(1)
    if text.startswith("@"):
        candidate = text[1:].strip()
        if _USERNAME_RE.fullmatch(candidate):
            return "username", candidate
        logger.warning("Некорректный @username: %s", text[:80])
        return "unknown", ""

    # 3. Plain username
    if _USERNAME_RE.fullmatch(text):
        return "username", text

    # 4. URL -> domain
    if text.lower().startswith(("http://", "https://")):
        host = _strip_domain(text)
        if host:
            return "domain", host
        logger.warning("Из URL не удалось извлечь домен: %s", text[:120])
        return "unknown", ""

    # 5. Domain-like value (contains a dot, no @)
    if "." in text and "@" not in text:
        host = _strip_domain(text)
        if host:
            return "domain", host

    logger.warning("Не удалось определить тип входа: %s", text[:120])
    return "unknown", ""


def detect_input_type(value: str) -> str:
    """Returns email / username / domain / unknown for a single input line."""
    return normalize_input(value)[0]


def is_known_type(value: str) -> bool:
    return detect_input_type(value) in {"email", "username", "domain"}
