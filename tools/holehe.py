# tools/holehe.py — wrapper around Holehe.
#
# Holehe checks where an email is registered.
# It does NOT notify the owner.
#
# IMPORTANT: Holehe output format (see holehe/core.py):
#   [+] site.com                    — the email IS FOUND on this site
#   [+] site.com recovery@mail.com  — found + service metadata
#   [-] site.com                    — the email is NOT found
#   [x] site.com                    — rate limit (could not check)
#   [+] Email used                  — LEGEND (not a site!)
#   [-] Email not used              — LEGEND (not a site!)
#   [x] Rate limit                  — LEGEND (not a site!)
#   [+] Twitter : @...              — service line
#
# We catch ONLY "[+] <site>" lines, where <site> is a valid domain.
# Everything that follows the domain (email recovery / phone / FullName)
# is stored in the "details" field, but is not treated as a site.
# We drop the legend and service lines.

import re
import subprocess

import config
from logger import get_logger
from utils.proxy_manager import get_working_proxy, mask_proxy, proxy_env


logger = get_logger("tools.holehe")

# ANSI sequences (in case --no-color did not work)
_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")

# Strict domain: at least one dot, TLD — letters only (2+).
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)"
    r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"[a-z]{2,63}$",
    re.IGNORECASE,
)

# Legend lines that Holehe prints at the end of the report
_LEGEND_LABELS = {
    "email",
    "email used",
    "email not used",
    "rate limit",
    "twitter",
    "github",
    "for btc donations",
}

# [+] site.com [metadata]
_USED_RE = re.compile(r"^\s*\[\+\]\s+(\S+)(.*)$")
# [x] site.com [metadata]
_RATE_RE = re.compile(r"^\s*\[x\]\s+(\S+)(.*)$")


def _strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text or "")


def _is_valid_domain(text: str) -> bool:
    """
    True only if text is a real domain like site.com.

    Rejects:
      • "Email", "Email used", "Rate limit", "Twitter" (no dot);
      • "user@example.com" (does not match the regex);
      • "http://site.com" (does not match the regex);
      • "site" (no dot).
    """
    text = (text or "").strip().lower()
    if not text:
        return False
    if text in _LEGEND_LABELS:
        return False
    return bool(_DOMAIN_RE.fullmatch(text))


def _clean_details(rest: str) -> str:
    """Removes extra separators from the tail of a Holehe line."""
    rest = _strip_ansi(rest).strip()
    return rest.strip(" /|-—\t")


def parse_holehe_output(raw: str) -> dict:
    """
    Parses Holehe stdout.

    Returns:
      {
        "found": [{"site": "github.com", "url": "https://github.com",
                   "details": "..."}],
        "rate_limited": ["site.com", ...]
      }
    """
    raw = _strip_ansi(raw or "")
    found = []
    rate_limited = []
    seen_found = set()
    seen_rate = set()

    for line in raw.splitlines():
        # [+] site.com — FOUND
        m = _USED_RE.match(line)
        if m:
            candidate = m.group(1).strip().strip(".,;:")
            if _is_valid_domain(candidate):
                domain = candidate.lower()
                if domain not in seen_found:
                    seen_found.add(domain)
                    item = {
                        "site": domain,
                        "url": f"https://{domain}",
                    }
                    details = _clean_details(m.group(2))
                    if details:
                        item["details"] = details
                    found.append(item)
            continue

        # [x] site.com — RATE LIMIT
        m = _RATE_RE.match(line)
        if m:
            candidate = m.group(1).strip().strip(".,;:")
            if _is_valid_domain(candidate):
                domain = candidate.lower()
                if domain not in seen_rate:
                    seen_rate.add(domain)
                    rate_limited.append(domain)

    return {"found": found, "rate_limited": rate_limited}


def run_holehe(email: str) -> dict:
    """
    Runs Holehe for an email.

    Holehe has no --proxy flag, so HTTP(S)_PROXY/ALL_PROXY environment
    variables are used. If a proxy fails, the call is retried directly once.

    Returns:
    {
      "email": "...",
      "found": [{"site": "...", "url": "...", "details": "..."}],
      "rate_limited": [...],   # sites that could not be checked
      "raw": "..."
    }
    """
    logger.info("Запуск Holehe: %s", email)
    cmd = [
        "holehe", email,
        "--only-used",     # show only found ones
        "--no-color",
        "--no-clear",
    ]

    proxy = None
    if config.USE_PROXY:
        try:
            proxy = get_working_proxy()
        except Exception as exc:
            logger.warning("Не удалось получить прокси для Holehe: %s", exc)
        if proxy:
            logger.info("Holehe через прокси %s", mask_proxy(proxy))
        else:
            logger.warning("Рабочий прокси не найден — Holehe напрямую")

    attempts = [proxy, None] if proxy else [None]
    last_error = None

    for index, attempt in enumerate(attempts):
        using_proxy = bool(attempt)
        if index > 0:
            logger.warning("Holehe fallback на прямое соединение после прокси")

        env = proxy_env(attempt) if attempt else None
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=180,
                env=env,
            )
        except FileNotFoundError:
            logger.warning("Holehe не найден")
            return {"email": email, "found": [], "rate_limited": [],
                    "error": "Holehe не найден"}
        except subprocess.TimeoutExpired:
            if using_proxy and index + 1 < len(attempts):
                logger.warning("Holehe timeout через прокси — пробуем напрямую")
                last_error = "Holehe не успел за 3 минуты"
                continue
            logger.warning("Holehe timeout (180 сек)")
            return {"email": email, "found": [], "rate_limited": [],
                    "error": "Holehe не успел за 3 минуты"}
        except Exception as exc:
            logger.error("Ошибка Holehe: %s", exc, exc_info=True)
            if using_proxy and index + 1 < len(attempts):
                last_error = f"Holehe: {exc}"
                continue
            return {"email": email, "found": [], "rate_limited": [],
                    "error": f"Holehe: {exc}"}

        raw = result.stdout or ""
        parsed = parse_holehe_output(raw)
        rate_limited = parsed["rate_limited"]

        # A proxy that yields only rate limits or a non-zero exit is not
        # useful; retry directly before giving up.
        if using_proxy and not parsed["found"] and (
            result.returncode != 0 or rate_limited or not raw.strip()
        ):
            logger.warning(
                "Holehe через прокси не дал результатов "
                "(код %s, rate-limit %s) — fallback на прямое соединение",
                result.returncode, len(rate_limited),
            )
            last_error = (
                (result.stderr or "").strip()[:500]
                or "Holehe: прокси не дал результатов"
            )
            continue

        response = {
            "email": email,
            "found": parsed["found"],
            "rate_limited": rate_limited,
            "raw": raw[:5000],   # truncate so the JSON does not bloat
        }

        logger.info(
            "Holehe завершен: найдено %s сайтов, rate-limit %s",
            len(parsed["found"]), len(rate_limited),
        )

        if result.returncode != 0 and not parsed["found"]:
            stderr = (result.stderr or "").strip()
            if stderr:
                response["error"] = stderr[:500]
                logger.warning(
                    "Holehe код %s, stderr: %s",
                    result.returncode, stderr[:300],
                )
        return response

    logger.warning("Holehe не удался: %s", last_error)
    return {"email": email, "found": [], "rate_limited": [],
            "error": last_error or "Holehe: неизвестная ошибка"}
