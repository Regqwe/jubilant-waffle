"""Pure domain heuristics for conservative token estimation, false-positive scoring, and similarity deduplication."""

from __future__ import annotations

import difflib
import re
from typing import Any, Callable, TypeVar

from zeronoise.core.domain.models import RuleEntry, normalize_domain

_T = TypeVar("_T")

_BIDI_RE = re.compile(r"[\u200e\u200f\u202a-\u202e\u2066-\u2069]")
_TRAILING_COUNTER_RE = re.compile(r"\s*[\(\[]\d{1,7}[\)\]]\s*$")
_REPLY_PREFIX_RE = re.compile(r"\bin\s+reply\s+to\b[^:]{0,60}:?", re.IGNORECASE)
_SPACE_RE = re.compile(r"\s+")
_TOKEN_RE = re.compile(r"[a-zа-яё0-9]+", re.IGNORECASE)


_WORK_OR_DEV_DOMAIN_HINTS = (
    "github.com",
    "gitlab.com",
    "stackoverflow.com",
    "docs.python.org",
    "learn.microsoft.com",
    "developer.mozilla.org",
    "arxiv.org",
    "pypi.org",
    "wikipedia.org",
    "rust-lang.org",
)


def estimate_tokens_conservative(text: str) -> int:
    """Conservative UTF-8 token estimator (~3 UTF-8 bytes/token, safe for Cyrillic + JSON)."""
    if not text:
        return 0
    return max(1, (len(text.encode("utf-8")) + 2) // 3)


def score_false_positive_risk(
    event: dict[str, Any],
    *,
    allowed_topics: list[str],
    rules: list[RuleEntry],
    domain_allow_counts: dict[str, int],
    rule_block_counts: dict[int, int] | None = None,
) -> tuple[float, list[str], str, int | None]:
    """Scores a BLOCK event for false-positive likelihood using purely local signals (0 LLM tokens)."""
    app_or_domain = str(event.get("app_or_domain") or "").strip()
    dom = normalize_domain(app_or_domain) or app_or_domain.lower()
    url = str(event.get("url") or "")
    title = str(event.get("title") or "")
    reason = str(event.get("reason") or "")
    category = str(event.get("category") or "")
    layer = str(event.get("engine_layer") or "")
    conf = float(event.get("confidence") or 0.0)
    noise = float(event.get("noise_score") or 0.0)

    score = 0.0
    signals: list[str] = []
    matched_rule_id: int | None = None

    hay = f"{title} {url} {reason}".lower()
    reason_low = reason.lower()

    # 1. Borderline confidence or borderline noise score
    if conf < 0.80 or (0.45 <= noise <= 0.78):
        score += 0.34
        signals.append("borderline_confidence")

    # 2. Match dynamic DB rule if present (especially agent_auto or keyword trigger)
    for r in rules:
        if not r.enabled:
            continue
        r_val = (r.value or "").strip().lower()
        if not r_val:
            continue
        if r.kind in {"blocked_domain", "hard_block_domain"} and dom and (dom == r_val or dom.endswith(f".{r_val}")):
            matched_rule_id = r.id
            if r.origin == "agent_auto":
                score += 0.28
                signals.append("agent_auto_rule")
                if rule_block_counts and rule_block_counts.get(r.id, 0) >= 3:
                    score += 0.14
                    signals.append("agent_auto_rule_burst")
            break
        if r.kind == "blocked_keyword" and (r_val in hay or r_val in category.lower()):
            matched_rule_id = r.id
            score += 0.22
            if r.origin == "agent_auto":
                signals.append("agent_auto_keyword")
            break
        if r.kind == "blocked_url_pattern" and r_val in url.lower():
            matched_rule_id = r.id
            break

    # 3. Single keyword / heuristic match on a domain where user also has ALLOW traffic
    allow_hits = domain_allow_counts.get(dom, 0) if dom else 0
    is_keyword_trigger = ("ключев" in reason_low) or ("keyword" in reason_low) or ("триггер" in reason_low)
    if allow_hits >= 1 and (is_keyword_trigger or layer in {"fast_rules", "cache:fast_rules"}):
        score += 0.32
        signals.append("keyword_on_mixed_domain")
    elif allow_hits >= 2:
        score += 0.22
        signals.append("mixed_domain_history")

    # 4. Matches user's allowed topics
    topic_match = any((t or "").strip().lower() in hay for t in allowed_topics if (t or "").strip())
    if topic_match:
        score += 0.30
        signals.append("matches_allowed_topic")

    # 5. Technical/work domain block (non-hard-block)
    if dom and any(dom == d or dom.endswith(f".{d}") for d in _WORK_OR_DEV_DOMAIN_HINTS):
        score += 0.35
        signals.append("work_dev_domain")

    score = max(0.0, min(1.0, score))
    if matched_rule_id is not None and any(s in signals for s in ("agent_auto_rule", "agent_auto_rule_burst", "agent_auto_keyword")):
        suggested = "disable_rule"
    elif dom:
        suggested = "whitelist_domain"
    else:
        suggested = "confirm_block"

    return score, signals, suggested, matched_rule_id


def normalize_for_similarity(text: str) -> str:
    """Normalizes titles/snippets for high-similarity deduplication (strips bidi, counters, reply noise)."""
    s = _BIDI_RE.sub("", str(text or ""))
    s = _TRAILING_COUNTER_RE.sub("", s.strip())
    s = _REPLY_PREFIX_RE.sub(" ", s)
    s = s.lower()
    s = _SPACE_RE.sub(" ", s).strip()
    return s


def text_similarity_score(text_a: str, text_b: str) -> float:
    """Returns similarity in [0.0, 1.0] combining containment, token Jaccard, and prefix SequenceMatcher."""
    a = normalize_for_similarity(text_a)
    b = normalize_for_similarity(text_b)
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    if a == b:
        return 1.0

    short, long = (a, b) if len(a) <= len(b) else (b, a)
    if len(short) >= 16 and short in long:
        return 0.95

    raw_ta = _TOKEN_RE.findall(a)
    raw_tb = _TOKEN_RE.findall(b)
    tok_a = {t for t in raw_ta if len(t) > 1} if len(raw_ta) >= 3 else set(raw_ta)
    tok_b = {t for t in raw_tb if len(t) > 1} if len(raw_tb) >= 3 else set(raw_tb)
    jaccard = 0.0
    if tok_a and tok_b:
        inter = len(tok_a & tok_b)
        union = len(tok_a | tok_b)
        if union > 0:
            jaccard = inter / union

    seq_ratio = difflib.SequenceMatcher(None, a[:180], b[:180]).ratio()
    return max(jaccard, seq_ratio)


def deduplicate_similar_items(
    items: list[_T],
    *,
    key_fn: Callable[[_T], str],
    text_fn: Callable[[_T], str],
    id_fn: Callable[[_T], int] | None = None,
    threshold: float = 0.78,
) -> list[dict[str, Any]]:
    """Clusters high-similarity items sharing the same normalized key while preserving input order."""
    clusters_by_key: dict[str, list[dict[str, Any]]] = {}
    ordered: list[dict[str, Any]] = []
    thresh = max(0.5, min(1.0, float(threshold)))

    for item in items:
        key = (key_fn(item) or "").strip().lower()
        norm_txt = normalize_for_similarity(text_fn(item))
        item_id = int(id_fn(item)) if id_fn is not None else None

        bucket = clusters_by_key.setdefault(key, [])
        matched_cluster: dict[str, Any] | None = None
        for cl in bucket:
            if text_similarity_score(norm_txt, cl["norm_text"]) >= thresh:
                matched_cluster = cl
                break

        if matched_cluster is not None:
            matched_cluster["occurrences"] += 1
            if item_id is not None and item_id not in matched_cluster["similar_ids"]:
                matched_cluster["similar_ids"].append(item_id)
            continue

        new_cluster: dict[str, Any] = {
            "item": item,
            "occurrences": 1,
            "similar_ids": [item_id] if item_id is not None else [],
            "norm_text": norm_txt,
        }
        bucket.append(new_cluster)
        ordered.append(new_cluster)

    return [
        {
            "item": cl["item"],
            "occurrences": int(cl["occurrences"]),
            "similar_ids": list(cl["similar_ids"]),
        }
        for cl in ordered
    ]
