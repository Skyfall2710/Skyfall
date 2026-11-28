# correlation.py — simple YAML-driven correlation engine.
#
# Rules live in rules/*.yaml. A rule matches normalized OSINT data (sites,
# emails, IPs, nicks, observations, input type/value) and emits a correlation
# with a confidence and a human-readable reason.
#
# Public API:
#   load_rules(directory=None) -> list[dict]
#   apply_correlation_rules(normalized, directory=None) -> list[dict]
#   correlate(normalized, directory=None) -> list[dict]  (alias)
#
# Rule shape:
#
#   version: 1
#   rules:
#     - id: github-twitter
#       description: GitHub + Twitter
#       when:
#         all:
#           - field: site
#             operator: equals
#             value: github.com
#           - field: site
#             operator: equals
#             value: twitter.com
#       then:
#         confidence: medium
#         reason: "Cross-platform developer footprint"
#
# Supported fields: site, email, ip, nick, observation, input_type,
# input_value. Supported operators: equals/eq, not_equals, contains, in,
# regex, exists.

from __future__ import annotations

import os
import re
from collections import defaultdict
from urllib.parse import urlsplit

import config
from logger import get_logger

try:
    import yaml
except ImportError:  # pragma: no cover - requirements include PyYAML
    yaml = None


logger = get_logger("correlation")

_VALID_FIELDS = {
    "site", "email", "ip", "nick", "observation",
    "input_type", "input_value",
}
_VALID_OPERATORS = {
    "equals", "eq", "not_equals", "contains", "in", "regex", "exists",
}


# ============================================================
# VALUES FROM NORMALIZED DATA
# ============================================================

def _add(values: list, value) -> None:
    text = str(value or "").strip()
    if text and text not in values:
        values.append(text)


def _site_values(normalized: dict) -> list:
    values = []
    for item in normalized.get("sites") or []:
        if not isinstance(item, dict):
            continue
        _add(values, item.get("site"))
        url = str(item.get("url") or "").strip()
        if url:
            try:
                host = urlsplit(url).hostname
            except ValueError:
                host = None
            if host:
                _add(values, host)
                _add(values, host.removeprefix("www."))
    return values


def _build_values(normalized: dict) -> dict:
    return {
        "site": _site_values(normalized),
        "email": [str(item).strip() for item in normalized.get("emails") or []],
        "ip": [str(item).strip() for item in normalized.get("ips") or []],
        "nick": [str(item).strip() for item in normalized.get("nicks") or []],
        "observation": [
            str(item) for item in normalized.get("observations") or []
        ],
        "input_type": [str(normalized.get("input_type") or "")],
        "input_value": [str(normalized.get("input_value") or "")],
    }


# ============================================================
# RULE LOADING
# ============================================================

def load_rules(directory: str = None) -> list:
    """Loads all .yaml/.yml files from the rules directory."""
    if yaml is None:
        logger.warning("PyYAML не установлен — корреляция пропущена")
        return []

    directory = directory or config.CORRELATION_RULES_DIR
    if not directory or not os.path.isdir(directory):
        logger.warning("Каталог правил не найден: %s", directory)
        return []

    rules = []
    seen_ids = set()
    for filename in sorted(os.listdir(directory)):
        if not filename.lower().endswith((".yaml", ".yml")):
            continue
        path = os.path.join(directory, filename)
        try:
            with open(path, "r", encoding="utf-8") as handle:
                payload = yaml.safe_load(handle)
        except (OSError, yaml.YAMLError) as exc:
            logger.warning("Не удалось прочитать правило %s: %s", path, exc)
            continue

        if isinstance(payload, dict):
            raw_rules = payload.get("rules") or payload.get("correlation_rules") or []
        elif isinstance(payload, list):
            raw_rules = payload
        else:
            raw_rules = []

        for raw in raw_rules:
            if not isinstance(raw, dict):
                continue
            rule_id = str(raw.get("id") or "").strip()
            if not rule_id or rule_id in seen_ids:
                logger.warning("Пропущено правило без id/с дублем id: %s", path)
                continue
            if not (raw.get("when") or raw.get("conditions")):
                logger.warning("Правило %s без условия when/conditions", rule_id)
                continue
            seen_ids.add(rule_id)
            rule = dict(raw)
            rule["_file"] = filename
            rules.append(rule)

    logger.debug("Загружено правил корреляции: %s", len(rules))
    return rules


# ============================================================
# MATCHING
# ============================================================

def _normalize_text(value) -> str:
    text = str(value or "").strip().casefold().rstrip(".")
    if text.startswith("www."):
        text = text[4:]
    return text


def _match_value(actual, operator: str, expected) -> bool:
    actual_text = _normalize_text(actual)
    operator = (operator or "equals").strip().lower()
    if operator not in _VALID_OPERATORS:
        operator = "equals"

    if operator == "exists":
        return bool(actual_text)
    if operator in {"equals", "eq"}:
        return actual_text == _normalize_text(expected)
    if operator == "not_equals":
        return actual_text != _normalize_text(expected)
    if operator == "contains":
        if isinstance(expected, (list, tuple)):
            return any(_normalize_text(item) in actual_text for item in expected)
        return _normalize_text(expected) in actual_text
    if operator == "in":
        if isinstance(expected, (list, tuple, set)):
            return actual_text in {_normalize_text(item) for item in expected}
        return actual_text == _normalize_text(expected)
    if operator == "regex":
        try:
            return bool(re.search(str(expected), str(actual), re.IGNORECASE))
        except re.error:
            return False
    return False


def _condition(condition: dict) -> tuple:
    field = str(condition.get("field") or "").strip().lower()
    operator = str(condition.get("operator") or "equals").strip().lower()
    value = condition.get("value")
    # Friendly aliases: {field: site, equals: github.com}.
    for name in _VALID_OPERATORS:
        if name in condition and name != "operator":
            operator = name
            value = condition[name]
            break
    return field, operator, value


def _match_all(conditions: list, values: dict) -> tuple:
    used = defaultdict(set)
    matched = []
    for condition in conditions:
        if not isinstance(condition, dict):
            return False, []
        field, operator, expected = _condition(condition)
        if field not in _VALID_FIELDS:
            return False, []
        candidates = values.get(field, [])
        found = False
        for index, actual in enumerate(candidates):
            if index in used[field]:
                continue
            if _match_value(actual, operator, expected):
                used[field].add(index)
                matched.append(actual)
                found = True
                break
        if not found:
            return False, []
    return True, matched


def _match_any(conditions: list, values: dict) -> tuple:
    for condition in conditions:
        if not isinstance(condition, dict):
            continue
        field, operator, expected = _condition(condition)
        if field not in _VALID_FIELDS:
            continue
        for actual in values.get(field, []):
            if _match_value(actual, operator, expected):
                return True, [actual]
    return False, []


def _evaluate(rule: dict, values: dict) -> tuple:
    when = rule.get("when") or rule.get("conditions")
    if isinstance(when, list):
        return _match_all(when, values)
    if not isinstance(when, dict):
        return False, []
    if isinstance(when.get("all"), list):
        return _match_all(when["all"], values)
    if isinstance(when.get("any"), list):
        return _match_any(when["any"], values)
    if "field" in when:
        return _match_all([when], values)
    return False, []


# ============================================================
# PUBLIC API
# ============================================================

def apply_correlation_rules(normalized: dict, directory: str = None) -> list:
    """Applies all rules and appends [CORRELATION] observations."""
    if not config.CORRELATION_ENABLED:
        return []
    if not isinstance(normalized, dict):
        return []

    rules = load_rules(directory)
    values = _build_values(normalized)
    matches = []

    for rule in rules:
        matched, evidence = _evaluate(rule, values)
        if not matched:
            continue

        then = rule.get("then") if isinstance(rule.get("then"), dict) else {}
        result = {
            "id": str(rule.get("id") or ""),
            "description": str(rule.get("description") or rule.get("id") or ""),
            "confidence": str(
                then.get("confidence") or rule.get("confidence") or "medium"
            ).lower(),
            "reason": str(
                then.get("reason") or rule.get("reason") or rule.get("description") or ""
            ).strip(),
            "evidence": evidence,
            "rule_file": rule.get("_file", ""),
        }
        matches.append(result)

        detail = result["description"] or result["id"]
        reason = f" — {result['reason']}" if result["reason"] else ""
        if not isinstance(normalized.get("observations"), list):
            normalized["observations"] = []
        normalized["observations"].append(
            f"[CORRELATION] {detail} (confidence: {result['confidence']}){reason}"
        )

    normalized["correlations"] = matches
    if matches:
        logger.info("Корреляция: сработало правил %s", len(matches))
    return matches


def correlate(normalized: dict, directory: str = None) -> list:
    """Alias kept for callers that use the shorter name."""
    return apply_correlation_rules(normalized, directory)
