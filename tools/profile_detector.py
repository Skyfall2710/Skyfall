# tools/profile_detector.py — Fake Profile Detection.
#
# The detector combines two independent ideas:
#
#   1. Content Asymmetry Index (CAI)
#      A profile that has an audience but no content is asymmetric:
#          CAI = log2((followers + 1) / (posts + 1))
#      Large positive CAI  -> many followers, almost no posts.
#      Large negative CAI  -> lots of posts, no audience (content farm).
#      The index is combined with account age and the follower/following
#      ratio, which catches "young account + huge audience" profiles.
#
#   2. Graph-theoretic pruning
#      If the profile carries interaction data (edges/connections) or
#      follower/following samples, we build a graph and iteratively prune
#      nodes of degree <= 1 (leaf peeling / 2-core). A network that almost
#      completely disappears after pruning consists of one-way leaves —
#      a strong sign of purchased followers. Reciprocity of the
#      follower/following samples is used as a cheap graph signal when
#      no full edge list is available.
#
# The signals are weighted, normalized by the data that is actually
# available, and then scaled by coverage. Sparse profiles therefore never
# receive an over-confident verdict: missing data lowers confidence instead
# of being treated as evidence of fraud.
#
# Public API:
#   analyze_profile_authenticity(profile_data, lang="ru") -> dict
#       {"is_fake": bool, "confidence": 0..100, "reasons": [str, ...]}
#
# The function never raises on malformed input: unknown/missing fields are
# ignored and are reported in "reasons".

from __future__ import annotations

import datetime as _dt
import math
import re
from collections import defaultdict, deque

# A profile is marked as fake when confidence reaches this threshold.
FAKE_CONFIDENCE_THRESHOLD = 70

# Total weight of all signals. Coverage = available_weight / TOTAL_WEIGHT.
# The signal weights sum to exactly 110 (kept as a named constant so the
# confidence formula stays readable).
_TOTAL_WEIGHT = 110

# ---------------------------------------------------------------------------
# Field aliases (different OSINT tools use different names)
# ---------------------------------------------------------------------------

_FOLLOWER_KEYS = (
    "followers", "follower_count", "followers_count", "subscribers",
    "subscriber_count", "fans", "fans_count",
)
_FOLLOWING_KEYS = (
    "following", "following_count", "friends", "friends_count",
    "subscriptions", "subscriptions_count",
)
_POSTS_KEYS = (
    "posts", "post_count", "posts_count", "media_count", "statuses_count",
    "tweet_count", "publications", "videos_count", "photos_count",
)
_BIO_KEYS = ("bio", "description", "about", "bio_text", "summary", "headline")
_AVATAR_KEYS = (
    "avatar", "avatar_url", "avatarUrl", "profile_image", "profile_image_url",
    "profile_pic", "profile_pic_url", "picture", "photo", "image",
)
_HAS_AVATAR_KEYS = ("has_avatar", "avatar_present", "has_profile_picture")
_CREATED_KEYS = (
    "creation_date", "created_at", "created", "created_date", "joined_at",
    "join_date", "account_created", "registered_at", "registration_date",
)
_USERNAME_KEYS = ("username", "nick", "handle", "login", "screen_name", "user")
_VERIFIED_KEYS = ("verified", "is_verified", "blue_badge", "verification")
_FOLLOWERS_SAMPLE_KEYS = (
    "followers_sample", "followers_list", "follower_list", "followers_ids",
)
_FOLLOWING_SAMPLE_KEYS = (
    "following_sample", "following_list", "following_ids", "friends_sample",
)

# Bio fragments that are typical for mass-produced accounts. The list is
# intentionally conservative: it adds evidence but never decides alone.
_TEMPLATE_BIO_RE = re.compile(
    r"(?i)("
    r"link\s+in\s+bio|link\s+in\s+the\s+bio|"
    r"dm\s+(me|for)|follow\s+(me|back)|"
    r"crypto|invest(ing|ment)?|trader|forex|binary\s+options|"
    r"airdrop|giveaway|free\s+followers|earn\s+(money|from\s+home)|"
    r"make\s+money|casino|betting|onlyfans|dating|"
    r"hot\s+(girls|singles)|click\s+(here|the\s+link)|"
    r"subscribe\s+to\s+my"
    r")"
)

# Default/placeholder avatars that platforms return for empty profiles.
_DEFAULT_AVATAR_RE = re.compile(
    r"(?i)(default|placeholder|identicon|no[-_]?avatar|blank|"
    r"missing|anonymous|gravatar.*\?d=)"
)

_EMOJI_ONLY_RE = re.compile(r"^[\W_]+$", re.UNICODE)
_URL_ONLY_RE = re.compile(r"^(?:https?://|www\.)\S+$", re.IGNORECASE)


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def _msg(lang: str, ru: str, en: str) -> str:
    """Returns a reason in the requested language."""
    return en if str(lang or "").lower().startswith("en") else ru


def _flatten(profile_data: dict) -> dict:
    """
    Returns a flat field dictionary.

    Accepts both a raw metadata dict ({"bio": ...}) and a site entry from
    Maigret/Diablinda ({"site": ..., "data": {...}}). Nested "metadata" or
    "profile" objects are also lifted one level up.
    """
    data = dict(profile_data) if isinstance(profile_data, dict) else {}
    nested = data.pop("data", None)
    if isinstance(nested, dict):
        merged = dict(nested)
        for key, value in data.items():
            # Site-level values win, but an explicitly empty site-level
            # value must not erase useful metadata.
            if value not in (None, ""):
                merged[key] = value
            else:
                merged.setdefault(key, value)
        data = merged

    for nested_key in ("metadata", "profile", "profile_data"):
        nested = data.get(nested_key)
        if isinstance(nested, dict):
            for key, value in nested.items():
                data.setdefault(key, value)

    return data


def _first_value(data: dict, keys) -> object:
    """First non-empty value among the aliases, or None."""
    for key in keys:
        if key in data and data[key] not in (None, ""):
            return data[key]
    return None


def _has_any_key(data: dict, keys) -> bool:
    return any(key in data for key in keys)


def _as_bool(value) -> bool | None:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if value is None:
        return None
    text = str(value).strip().lower()
    if text in {"true", "yes", "y", "1", "да", "истина", "verified"}:
        return True
    if text in {"false", "no", "n", "0", "нет", "ложь", "unverified"}:
        return False
    return None


def _as_int(value) -> int | None:
    """
    Converts "1,234", "1.2K", "10 тыс.", 1234 and lists to a non-negative int.
    Returns None when the value cannot be interpreted as a count.
    """
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, dict):
        for key in ("count", "total", "value", "followers", "following", "posts"):
            if key in value:
                return _as_int(value[key])
        return len(value)
    if isinstance(value, (list, tuple, set, frozenset)):
        return len(value)
    if isinstance(value, (int, float)):
        try:
            number = float(value)
        except (TypeError, ValueError):
            return None
        if not math.isfinite(number):
            return None
        return max(0, int(number))

    text = str(value).strip().lower().replace("\xa0", "").replace(" ", "")
    if not text:
        return None

    match = re.search(r"([0-9]+(?:[.,][0-9]+)?)\s*(k|m|b|тыс\.?|млн\.?|млрд\.?)?", text)
    if not match:
        return None

    raw_number = match.group(1)
    suffix = (match.group(2) or "").rstrip(".")
    multiplier = {
        "k": 1_000,
        "m": 1_000_000,
        "b": 1_000_000_000,
        "тыс": 1_000,
        "млн": 1_000_000,
        "млрд": 1_000_000_000,
    }.get(suffix, 1)

    if multiplier != 1:
        raw_number = raw_number.replace(",", ".")
    else:
        # No suffix: decide whether a dot/comma is a thousands separator
        # or a decimal mark. "50,000" -> 50000, "1,2" -> 1.2 (truncated).
        if "." in raw_number and "," in raw_number:
            raw_number = raw_number.replace(",", "")
        elif raw_number.count(",") == 1 and len(raw_number.split(",")[1]) == 3:
            raw_number = raw_number.replace(",", "")
        elif raw_number.count(".") == 1 and len(raw_number.split(".")[1]) == 3:
            raw_number = raw_number.replace(".", "")
        else:
            raw_number = raw_number.replace(",", ".")

    try:
        number = float(raw_number) * multiplier
    except (TypeError, ValueError):
        return None
    if not math.isfinite(number):
        return None
    return max(0, int(number))


def _parse_date(value) -> _dt.datetime | None:
    """Parses a date/timestamp into an aware UTC datetime."""
    if value is None or isinstance(value, bool):
        return None

    now = _dt.datetime.now(_dt.timezone.utc)

    if isinstance(value, (int, float)):
        timestamp = float(value)
        if not math.isfinite(timestamp):
            return None
        # Heuristic: milliseconds vs seconds.
        if timestamp > 1e12:
            timestamp /= 1000.0
        try:
            return _dt.datetime.fromtimestamp(timestamp, tz=_dt.timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None

    text = str(value).strip()
    if not text:
        return None

    # "2020-01-01T00:00:00Z" -> "+00:00"
    iso_text = text.replace("Z", "+00:00")
    try:
        parsed = _dt.datetime.fromisoformat(iso_text)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=_dt.timezone.utc)
        return parsed.astimezone(_dt.timezone.utc)
    except ValueError:
        pass

    formats = (
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d",
        "%Y/%m/%d",
        "%d.%m.%Y",
        "%d-%m-%Y",
        "%m/%d/%Y",
        "%d %b %Y",
        "%b %d, %Y",
        "%B %Y",
        "%b %Y",
        "%Y",
    )
    for fmt in formats:
        try:
            parsed = _dt.datetime.strptime(text, fmt)
        except ValueError:
            continue
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=_dt.timezone.utc)
        return parsed.astimezone(_dt.timezone.utc)

    # Bare Unix timestamp in a string.
    if re.fullmatch(r"\d{9,13}", text):
        return _parse_date(int(text))

    return None


def _age_days(created_at: _dt.datetime | None) -> float | None:
    if created_at is None:
        return None
    now = _dt.datetime.now(_dt.timezone.utc)
    return (now - created_at).total_seconds() / 86400.0


def _clamp(value: float, low: float = 0.0, high: float = 100.0) -> float:
    return max(low, min(high, value))


def _dedupe(items) -> list:
    seen = set()
    result = []
    for item in items:
        text = str(item or "").strip()
        if not text or text in seen:
            continue
        seen.add(text)
        result.append(text)
    return result


def _fmt_count(value) -> str:
    """Human-readable count without a thousands separator (stable in JSON)."""
    try:
        return str(int(value))
    except (TypeError, ValueError):
        return str(value)


# ---------------------------------------------------------------------------
# Graph-theoretic pruning
# ---------------------------------------------------------------------------

def _as_tokens(value) -> list:
    """Converts a sample list to lowercase string tokens."""
    if not isinstance(value, (list, tuple, set, frozenset)):
        return []
    tokens = []
    for item in value:
        if isinstance(item, dict):
            token = (
                item.get("username") or item.get("id") or item.get("handle")
                or item.get("url") or item.get("nick")
            )
        else:
            token = item
        token = str(token or "").strip().lower()
        if token:
            tokens.append(token)
    return tokens


def _extract_edges(data: dict) -> list:
    """
    Extracts an edge list from optional profile data.

    Supported shapes:
      edges: [[a, b], ...]
      edges: [{"source": a, "target": b}, ...]
      connections: [{"entity_a": a, "entity_b": b}, ...]
      graph: {"edges": [...]}
    """
    raw = data.get("edges")
    if raw is None:
        graph = data.get("graph")
        if isinstance(graph, dict):
            raw = graph.get("edges") or graph.get("connections")
        elif isinstance(graph, (list, tuple)):
            raw = graph
    if raw is None:
        raw = data.get("connections")

    if not isinstance(raw, (list, tuple)):
        return []

    edges = []
    seen = set()
    for entry in raw:
        if isinstance(entry, (list, tuple)) and len(entry) >= 2:
            source, target = entry[0], entry[1]
        elif isinstance(entry, dict):
            source = (
                entry.get("source") or entry.get("from") or entry.get("a")
                or entry.get("entity_a")
            )
            target = (
                entry.get("target") or entry.get("to") or entry.get("b")
                or entry.get("entity_b")
            )
        else:
            continue

        source = str(source or "").strip().lower()
        target = str(target or "").strip().lower()
        if not source or not target or source == target:
            continue
        key = (source, target) if source <= target else (target, source)
        if key in seen:
            continue
        seen.add(key)
        edges.append((source, target))
        if len(edges) >= 1000:
            break

    return edges


def _clustering(adjacency: dict, nodes) -> float:
    """Average local clustering coefficient of the surviving core."""
    node_list = sorted(nodes)[:200]   # keep the computation cheap
    if not node_list:
        return 0.0
    alive = set(nodes)
    total = 0.0
    for node in node_list:
        neighbours = [n for n in adjacency.get(node, ()) if n in alive]
        degree = len(neighbours)
        if degree < 2:
            continue
        links = 0
        for i in range(degree):
            for j in range(i + 1, degree):
                if neighbours[j] in adjacency.get(neighbours[i], ()):
                    links += 1
        total += 2.0 * links / (degree * (degree - 1))
    return total / len(node_list)


def _prune_graph(edges) -> dict:
    """
    Iteratively removes nodes of degree <= 1 (leaf peeling / 2-core).

    Returns metrics that describe how much of the graph survives.
    """
    adjacency = defaultdict(set)
    for source, target in edges:
        adjacency[source].add(target)
        adjacency[target].add(source)

    nodes = list(adjacency)
    node_count = len(nodes)
    if not node_count:
        return {
            "nodes": 0, "edges": 0, "core_nodes": 0,
            "pruned_ratio": 0.0, "core_ratio": 0.0,
            "avg_degree": 0.0, "clustering": 0.0, "edges_pruned": 0,
        }

    degree = {node: len(adjacency[node]) for node in nodes}
    alive = set(nodes)
    queue = deque(node for node in nodes if degree[node] <= 1)
    removed = 0

    while queue:
        node = queue.popleft()
        if node not in alive:
            continue
        alive.remove(node)
        removed += 1
        for neighbour in adjacency[node]:
            if neighbour in alive:
                degree[neighbour] -= 1
                if degree[neighbour] <= 1:
                    queue.append(neighbour)

    core_nodes = len(alive)
    return {
        "nodes": node_count,
        "edges": len(edges),
        "core_nodes": core_nodes,
        "pruned_ratio": removed / node_count,
        "core_ratio": core_nodes / node_count,
        "avg_degree": (2.0 * len(edges)) / node_count,
        "clustering": _clustering(adjacency, alive),
        "edges_pruned": removed,
    }


def _graph_signal(data: dict, lang: str):
    """
    Returns a signal dict or None when no graph data is available.

    Two data sources are supported:
      • an explicit edge list (edges/connections/graph.edges);
      • follower/following samples, used to compute reciprocity.
    """
    edges = _extract_edges(data)
    followers_sample = _as_tokens(
        _first_value(data, _FOLLOWERS_SAMPLE_KEYS)
        if _has_any_key(data, _FOLLOWERS_SAMPLE_KEYS) else None
    )
    following_sample = _as_tokens(
        _first_value(data, _FOLLOWING_SAMPLE_KEYS)
        if _has_any_key(data, _FOLLOWING_SAMPLE_KEYS) else None
    )
    # Some APIs return the follower/following lists directly under the
    # canonical field names instead of a dedicated "*_sample" field.
    if not followers_sample:
        raw_followers = data.get("followers")
        if isinstance(raw_followers, (list, tuple, set, frozenset)):
            followers_sample = _as_tokens(raw_followers)
    if not following_sample:
        raw_following = data.get("following")
        if isinstance(raw_following, (list, tuple, set, frozenset)):
            following_sample = _as_tokens(raw_following)

    reciprocity = None
    if followers_sample and following_sample:
        follower_set = set(followers_sample)
        following_set = set(following_sample)
        reciprocity = len(follower_set & following_set) / len(following_set)

    if not edges and reciprocity is None:
        return None

    points = 0
    reasons = []
    metrics = {}

    if edges:
        metrics = _prune_graph(edges)
        node_count = metrics["nodes"]
        pruned_ratio = metrics["pruned_ratio"]

        if node_count >= 8:
            if pruned_ratio >= 0.70:
                points += 10
                reasons.append(_msg(
                    lang,
                    f"Граф связей распался после pruning: удалено "
                    f"{pruned_ratio:.0%} узлов-листьев при {node_count} узлах — "
                    f"признак однонаправленных/купленных подписчиков.",
                    f"The interaction graph collapsed after pruning: "
                    f"{pruned_ratio:.0%} leaf nodes removed out of {node_count} — "
                    f"a sign of one-way or purchased followers.",
                ))
            elif pruned_ratio >= 0.50:
                points += 7
                reasons.append(_msg(
                    lang,
                    f"После pruning осталось {metrics['core_ratio']:.0%} узлов: "
                    f"аудитория выглядит разреженной.",
                    f"Only {metrics['core_ratio']:.0%} of nodes survived pruning: "
                    f"the audience looks sparse.",
                ))
            elif pruned_ratio >= 0.35:
                points += 4
                reasons.append(_msg(
                    lang,
                    f"Pruning удалил {pruned_ratio:.0%} графа — "
                    f"часть связей выглядит невзаимной.",
                    f"Pruning removed {pruned_ratio:.0%} of the graph — "
                    f"some connections look one-way.",
                ))

            if metrics["avg_degree"] < 1.2:
                points += 4
                reasons.append(_msg(
                    lang,
                    f"Средняя степень графа {metrics['avg_degree']:.2f} — "
                    f"почти нет пересекающихся связей между подписчиками.",
                    f"Average graph degree is {metrics['avg_degree']:.2f} — "
                    f"followers barely connect to each other.",
                ))
            if metrics["core_ratio"] < 0.20:
                points += 2

    if reciprocity is not None:
        if reciprocity < 0.05:
            points += 8
            reasons.append(_msg(
                lang,
                f"Взаимность подписок {reciprocity:.0%}: почти никто из "
                f"подписок не подписан в ответ.",
                f"Follow reciprocity is {reciprocity:.0%}: almost none of the "
                f"followed accounts follow back.",
            ))
        elif reciprocity < 0.15:
            points += 5
            reasons.append(_msg(
                lang,
                f"Низкая взаимность подписок ({reciprocity:.0%}) — "
                f"похоже на массфолловинг.",
                f"Low follow reciprocity ({reciprocity:.0%}) — "
                f"looks like mass-following.",
            ))
        elif reciprocity < 0.30:
            points += 3

    return {
        "weight": 14,
        "points": min(14, points),
        "reasons": reasons,
        "metrics": metrics or {"reciprocity": reciprocity},
    }


# ---------------------------------------------------------------------------
# Individual signals
# ---------------------------------------------------------------------------

def _age_followers_signal(age_days, followers, lang: str):
    """Young account + large audience is the strongest CAI-adjacent signal."""
    if age_days is None or followers is None:
        return None

    weight = 22
    reasons = []
    points = 0
    age = max(0.0, float(age_days))

    if age_days < 0:
        points = 12
        reasons.append(_msg(
            lang,
            "Дата создания аккаунта находится в будущем — данные профиля "
            "противоречивы.",
            "The account creation date is in the future — "
            "the profile data is inconsistent.",
        ))
        return {"weight": weight, "points": points, "reasons": reasons}

    followers_per_day = followers / max(age, 1.0)

    if age <= 3 and followers >= 1000:
        points = 22
        reasons.append(_msg(
            lang,
            f"Аккаунту {age:.0f} дн., но уже {_fmt_count(followers)} подписчиков — "
            f"рост неестественно быстрый.",
            f"The account is {age:.0f} days old but already has "
            f"{_fmt_count(followers)} followers — growth is unnaturally fast.",
        ))
    elif age <= 7 and followers >= 500:
        points = 20
        reasons.append(_msg(
            lang,
            f"Аккаунт создан {age:.0f} дн. назад и уже набрал "
            f"{_fmt_count(followers)} подписчиков.",
            f"The account was created {age:.0f} days ago and already gained "
            f"{_fmt_count(followers)} followers.",
        ))
    elif age <= 30 and followers_per_day >= 100:
        points = 22
        reasons.append(_msg(
            lang,
            f"Около {followers_per_day:.0f} новых подписчиков в день при возрасте "
            f"{age:.0f} дн. — нехарактерно для органического роста.",
            f"About {followers_per_day:.0f} new followers per day at "
            f"{age:.0f} days old — atypical for organic growth.",
        ))
    elif age <= 90 and followers_per_day >= 50:
        points = 18
        reasons.append(_msg(
            lang,
            f"{followers_per_day:.0f} подписчиков в день при возрасте "
            f"{age:.0f} дн. — подозрительно высокий темп.",
            f"{followers_per_day:.0f} followers per day at {age:.0f} days old — "
            f"suspiciously high growth.",
        ))
    elif age <= 7 and followers >= 100:
        points = 12
        reasons.append(_msg(
            lang,
            f"Очень молодой аккаунт ({age:.0f} дн.) с {_fmt_count(followers)} "
            f"подписчиками.",
            f"A very young account ({age:.0f} days) with "
            f"{_fmt_count(followers)} followers.",
        ))
    elif age <= 2 and followers < 100:
        # A brand-new empty account is weak evidence on its own.
        points = 4

    return {"weight": weight, "points": points, "reasons": reasons}


def _content_cai_signal(followers, posts, lang: str):
    """Content Asymmetry Index: audience size vs. content volume."""
    if followers is None or posts is None:
        return None

    weight = 22
    cai = math.log2((followers + 1) / (posts + 1))
    reasons = []
    points = 0

    if posts == 0 and followers >= 100:
        points = 22
        reasons.append(_msg(
            lang,
            f"CAI={cai:.1f}: {_fmt_count(followers)} подписчиков при полном "
            f"отсутствии постов — контент и аудитория не соответствуют друг другу.",
            f"CAI={cai:.1f}: {_fmt_count(followers)} followers with zero posts — "
            f"content and audience do not match.",
        ))
    elif cai >= 8:
        points = 22
        reasons.append(_msg(
            lang,
            f"CAI={cai:.1f}: аудитория на порядки больше объёма контента.",
            f"CAI={cai:.1f}: the audience is orders of magnitude larger than "
            f"the content volume.",
        ))
    elif cai >= 5:
        points = 16
        reasons.append(_msg(
            lang,
            f"CAI={cai:.1f}: подписчиков значительно больше, чем постов.",
            f"CAI={cai:.1f}: far more followers than posts.",
        ))
    elif cai >= 3:
        points = 10
        reasons.append(_msg(
            lang,
            f"CAI={cai:.1f}: заметный перекос аудитории относительно контента.",
            f"CAI={cai:.1f}: a noticeable audience-to-content imbalance.",
        ))
    elif cai <= -5:
        points = 8
        reasons.append(_msg(
            lang,
            f"CAI={cai:.1f}: много постов при почти нулевой аудитории — "
            f"похоже на контент-ферму.",
            f"CAI={cai:.1f}: many posts with almost no audience — "
            f"looks like a content farm.",
        ))
    elif posts >= 500 and followers == 0:
        points = 12
        reasons.append(_msg(
            lang,
            f"{_fmt_count(posts)} постов и ноль подписчиков — "
            f"признак автоматической генерации контента.",
            f"{_fmt_count(posts)} posts and zero followers — "
            f"a sign of automated content generation.",
        ))

    return {"weight": weight, "points": points, "reasons": reasons}


def _history_signal(posts, following, age_days, lang: str):
    """Empty posting history combined with heavy following."""
    if posts is None or following is None:
        return None

    weight = 18
    reasons = []
    points = 0

    if posts == 0 and following >= 500:
        points = 18
        reasons.append(_msg(
            lang,
            f"Нет постов, но {_fmt_count(following)} подписок — профиль "
            f"создан только для массфолловинга.",
            f"No posts but {_fmt_count(following)} following — the profile "
            f"exists only for mass-following.",
        ))
    elif posts == 0 and following >= 200:
        points = 15
        reasons.append(_msg(
            lang,
            f"Нет постов при {_fmt_count(following)} подписках — "
            f"нет истории контента.",
            f"No posts with {_fmt_count(following)} following — "
            f"no content history.",
        ))
    elif posts == 0 and following >= 50:
        points = 10
        reasons.append(_msg(
            lang,
            f"Нет постов при {_fmt_count(following)} подписках.",
            f"No posts with {_fmt_count(following)} following.",
        ))
    elif posts == 0 and (age_days or 0) >= 365:
        points = 12
        reasons.append(_msg(
            lang,
            f"Аккаунт существует {(age_days or 0) / 365:.1f} лет, но не имеет "
            f"ни одного поста.",
            f"The account is {(age_days or 0) / 365:.1f} years old but has "
            f"no posts at all.",
        ))
    elif posts <= 3 and following >= 300:
        points = 12
        reasons.append(_msg(
            lang,
            f"Всего {_fmt_count(posts)} постов при {_fmt_count(following)} "
            f"подписках — история почти пуста.",
            f"Only {_fmt_count(posts)} posts with {_fmt_count(following)} "
            f"following — the history is almost empty.",
        ))
    elif posts <= 10 and following >= 1000:
        points = 10
        reasons.append(_msg(
            lang,
            f"{_fmt_count(posts)} постов при {_fmt_count(following)} подписках — "
            f"непропорциональная активность.",
            f"{_fmt_count(posts)} posts with {_fmt_count(following)} following — "
            f"disproportionate activity.",
        ))
    elif posts == 0:
        points = 4

    return {"weight": weight, "points": points, "reasons": reasons}


def _ratio_signal(followers, following, lang: str):
    """Follower/following ratio: mass-following and empty-audience patterns."""
    if followers is None or following is None:
        return None

    weight = 12
    reasons = []
    points = 0

    if following >= 100 and followers == 0:
        points = 12
        reasons.append(_msg(
            lang,
            f"{_fmt_count(following)} подписок и ноль подписчиков — "
            f"никто не подписался в ответ.",
            f"{_fmt_count(following)} following and zero followers — "
            f"nobody follows back.",
        ))
    elif following >= 100:
        ratio = followers / following
        if ratio < 0.02:
            points = 12
            reasons.append(_msg(
                lang,
                f"Соотношение подписчиков и подписок {ratio:.3f} — "
                f"аудитории практически нет.",
                f"Follower/following ratio is {ratio:.3f} — "
                f"there is virtually no audience.",
            ))
        elif ratio < 0.05:
            points = 10
            reasons.append(_msg(
                lang,
                f"Соотношение подписчиков и подписок {ratio:.3f} — "
                f"сильный перекос в сторону подписок.",
                f"Follower/following ratio is {ratio:.3f} — "
                f"heavily skewed towards following.",
            ))
        elif followers > 0 and (following / max(followers, 1)) > 20:
            points = 8
            reasons.append(_msg(
                lang,
                f"Подписок в {following / max(followers, 1):.0f} раз больше, "
                f"чем подписчиков — массфолловинг.",
                f"Following is {following / max(followers, 1):.0f}× larger "
                f"than followers — mass-following.",
            ))

    return {"weight": weight, "points": points, "reasons": reasons}


def _bio_signal(data: dict, lang: str):
    """Empty, template-like or emoji-only bio."""
    if not _has_any_key(data, _BIO_KEYS):
        return None

    weight = 10
    reasons = []
    points = 0

    raw_bio = _first_value(data, _BIO_KEYS)
    bio = "" if raw_bio is None else str(raw_bio).strip()

    if not bio:
        points = 8
        reasons.append(_msg(
            lang,
            "Bio пустое — профиль не рассказывает ничего о владельце.",
            "The bio is empty — the profile says nothing about its owner.",
        ))
    elif _TEMPLATE_BIO_RE.search(bio):
        points = 10
        reasons.append(_msg(
            lang,
            f"Шаблонное bio («{bio[:60]}») — типично для массовых аккаунтов.",
            f"Template-like bio (“{bio[:60]}”) — typical for mass-produced accounts.",
        ))
    elif _URL_ONLY_RE.match(bio):
        points = 5
        reasons.append(_msg(
            lang,
            "Bio состоит только из ссылки — нет содержательного описания.",
            "The bio is only a link — there is no meaningful description.",
        ))
    elif len(bio) < 12 and _EMOJI_ONLY_RE.match(bio):
        points = 6
        reasons.append(_msg(
            lang,
            "Bio состоит только из символов/эмодзи.",
            "The bio consists only of symbols/emoji.",
        ))
    elif len(bio) >= 40 and len(bio.split()) >= 5:
        # A meaningful bio is a (small) argument for authenticity; it is
        # handled as a bonus below, not as a fake signal.

        points = 0

    return {"weight": weight, "points": points, "reasons": reasons}


def _avatar_signal(data: dict, lang: str):
    """Missing or default avatar."""
    has_bool = None
    if _has_any_key(data, _HAS_AVATAR_KEYS):
        has_bool = _as_bool(_first_value(data, _HAS_AVATAR_KEYS))

    if has_bool is None and not _has_any_key(data, _AVATAR_KEYS):
        return None

    weight = 8
    points = 0
    reasons = []
    has_avatar = has_bool

    if has_avatar is None:
        avatar = _first_value(data, _AVATAR_KEYS)
        if avatar is None:
            # The key exists but is an explicit empty value.
            has_avatar = False
        elif isinstance(avatar, bool):
            has_avatar = avatar
        else:
            text = str(avatar).strip()
            has_avatar = bool(text) and not _DEFAULT_AVATAR_RE.search(text)

    if not has_avatar:
        points = 8
        reasons.append(_msg(
            lang,
            "Аватарка отсутствует или является стандартной заглушкой.",
            "The avatar is missing or is a default placeholder.",
        ))

    return {
        "weight": weight,
        "points": points,
        "reasons": reasons,
        "has_avatar": has_avatar,
    }


def _username_signal(data: dict, lang: str):
    """Autogenerated-looking usernames (digits/random suffixes)."""
    if not _has_any_key(data, _USERNAME_KEYS):
        return None

    username = str(_first_value(data, _USERNAME_KEYS) or "").strip()
    if not username:
        return None

    weight = 4
    points = 0
    reasons = []
    clean = username.lstrip("@")

    if re.search(r"\d{6,}", clean):
        points = 4
        reasons.append(_msg(
            lang,
            f"Ник «{clean}» содержит длинный цифровой хвост — "
            f"похоже на автогенерацию.",
            f"The username “{clean}” has a long numeric suffix — "
            f"looks auto-generated.",
        ))
    elif re.fullmatch(r"[a-zA-Z]{8,}\d{4,}", clean) or (
        len(clean) >= 12 and len(re.findall(r"\d", clean)) >= 4
    ):
        points = 3
        reasons.append(_msg(
            lang,
            f"Ник «{clean}» выглядит как случайная строка с цифрами.",
            f"The username “{clean}” looks like a random string with digits.",
        ))
    elif re.fullmatch(r"[a-zA-Z]{2,5}\d{4,}", clean):
        points = 2
        reasons.append(_msg(
            lang,
            f"Ник «{clean}» — короткое имя с длинным цифровым суффиксом.",
            f"The username “{clean}” is a short name with a long numeric suffix.",
        ))

    return {"weight": weight, "points": points, "reasons": reasons}


# ---------------------------------------------------------------------------
# Main entry point
# ---------------------------------------------------------------------------

def analyze_profile_authenticity(profile_data: dict, lang: str = "ru") -> dict:
    """
    Estimates whether a profile is artificially constructed ("fake").

    Parameters
    ----------
    profile_data:
        Profile metadata. Recognised fields include bio, followers,
        following, posts, creation_date/created_at, avatar/has_avatar,
        username and optional graph data (edges/connections or
        followers_sample/following_sample).
        A site entry with a nested "data" dict is also accepted.
    lang:
        Reason language: "ru" (default) or "en".

    Returns
    -------
    dict
        {"is_fake": bool, "confidence": 0..100, "reasons": [str, ...]}

    The verdict is evidence-based: missing fields reduce coverage and
    therefore confidence, but are never treated as fraud by themselves.
    """
    data = _flatten(profile_data if isinstance(profile_data, dict) else {})

    followers = _as_int(_first_value(data, _FOLLOWER_KEYS))
    following = _as_int(_first_value(data, _FOLLOWING_KEYS))
    posts = _as_int(_first_value(data, _POSTS_KEYS))
    created_at = _parse_date(_first_value(data, _CREATED_KEYS))
    age_days = _age_days(created_at)
    verified = _as_bool(_first_value(data, _VERIFIED_KEYS))

    graph_signal = _graph_signal(data, lang)

    signals = []
    for signal in (
        _age_followers_signal(age_days, followers, lang),
        _content_cai_signal(followers, posts, lang),
        _history_signal(posts, following, age_days, lang),
        _ratio_signal(followers, following, lang),
        _bio_signal(data, lang),
        _avatar_signal(data, lang),
        _username_signal(data, lang),
        graph_signal,
    ):
        if signal is not None:
            signals.append(signal)

    reasons = []
    for signal in signals:
        reasons.extend(signal.get("reasons") or [])

    available_weight = sum(int(signal.get("weight") or 0) for signal in signals)
    points = sum(int(signal.get("points") or 0) for signal in signals)

    if not signals or available_weight <= 0:
        return {
            "is_fake": False,
            "confidence": 0,
            "reasons": [_msg(
                lang,
                "Недостаточно данных для оценки: нет bio, подписчиков, постов "
                "или даты создания профиля.",
                "Not enough data to assess the profile: no bio, followers, "
                "posts, or creation date.",
            )],
        }

    ratio = _clamp(points / available_weight, 0.0, 1.0)
    coverage = _clamp(available_weight / _TOTAL_WEIGHT, 0.0, 1.0)
    confidence = 100.0 * ratio * (0.55 + 0.45 * coverage)

    # Positive evidence lowers the score. It is deliberately weaker than
    # the fake signals: a verified badge can be bought, a long history
    # cannot be faked as cheaply.
    if verified:
        confidence -= 12
        reasons.append(_msg(
            lang,
            "Аккаунт верифицирован — это снижает вероятность фейка.",
            "The account is verified — this lowers the fake probability.",
        ))
    if age_days is not None and age_days >= 730 and (posts or 0) >= 100:
        confidence -= 10
        reasons.append(_msg(
            lang,
            f"Долгая история: аккаунту {age_days / 365:.1f} лет и есть "
            f"{_fmt_count(posts)} постов.",
            f"Long history: the account is {age_days / 365:.1f} years old "
            f"with {_fmt_count(posts)} posts.",
        ))
    if followers is not None and posts is not None and posts >= 100:
        if followers / max(posts, 1) <= 50 and (age_days or 0) >= 180:
            confidence -= 5

    # Hard floors for unambiguous combinations. They make sure that a
    # profile with only a couple of fields is still flagged when those
    # fields are extremely strong evidence.
    cai_value = None
    if followers is not None and posts is not None:
        cai_value = math.log2((followers + 1) / (posts + 1))

    if (
        age_days is not None and age_days < 7
        and followers is not None and followers >= 5000
    ):
        confidence = max(confidence, 82)
        reasons.append(_msg(
            lang,
            f"Критическая комбинация: {followers} подписчиков у аккаунта "
            f"моложе 7 дней.",
            f"Critical combination: {followers} followers on an account "
            f"younger than 7 days.",
        ))
    elif (
        age_days is not None and age_days < 7
        and followers is not None and followers >= 1000
    ):
        confidence = max(confidence, 76)
        reasons.append(_msg(
            lang,
            f"Очень быстрый рост: {followers} подписчиков за "
            f"{age_days:.0f} дн.",
            f"Very fast growth: {followers} followers in {age_days:.0f} days.",
        ))

    # A large audience with (almost) no content is the core CAI pattern.
    # It must not be diluted to a low score just because bio/avatar fields
    # were missing or looked normal.
    if posts == 0 and followers is not None and followers >= 500:
        confidence = max(confidence, 76)
        reasons.append(_msg(
            lang,
            f"Критическая асимметрия: {followers} подписчиков при нуле постов.",
            f"Critical asymmetry: {followers} followers with zero posts.",
        ))
    elif cai_value is not None and cai_value >= 8:
        confidence = max(confidence, 76)
        reasons.append(_msg(
            lang,
            f"CAI={cai_value:.1f}: критический перекос аудитории над контентом.",
            f"CAI={cai_value:.1f}: critical audience-to-content imbalance.",
        ))

    if (
        posts == 0 and followers is not None and followers >= 1000
        and following is not None and following >= 100
    ):
        confidence = max(confidence, 78)
        reasons.append(_msg(
            lang,
            "Критическая комбинация: ноль постов, тысячи подписчиков и "
            "сотни подписок.",
            "Critical combination: zero posts, thousands of followers, and "
            "hundreds of following.",
        ))

    # A graph that is almost entirely leaf nodes is strong evidence too.
    if graph_signal is not None:
        graph_metrics = graph_signal.get("metrics") or {}
        if (
            int(graph_metrics.get("nodes") or 0) >= 10
            and float(graph_metrics.get("pruned_ratio") or 0) >= 0.70
        ):
            confidence = max(confidence, 72)
            reasons.append(_msg(
                lang,
                "Граф связей почти полностью состоит из листьев — "
                "аудитория не образует устойчивого ядра.",
                "The interaction graph consists almost entirely of leaves — "
                "the audience does not form a stable core.",
            ))

    confidence = int(round(_clamp(confidence, 0.0, 100.0)))
    is_fake = confidence >= FAKE_CONFIDENCE_THRESHOLD

    reasons = _dedupe(reasons)
    if not reasons:
        reasons.append(_msg(
            lang,
            "Явных признаков искусственного профиля не найдено.",
            "No obvious signs of an artificial profile were found.",
        ))
    elif is_fake:
        reasons.append(_msg(
            lang,
            f"Итоговая уверенность {confidence}% — профиль похож на "
            f"искусственно сконструированный.",
            f"Final confidence is {confidence}% — the profile looks "
            f"artificially constructed.",
        ))

    return {
        "is_fake": bool(is_fake),
        "confidence": confidence,
        "reasons": reasons,
    }
