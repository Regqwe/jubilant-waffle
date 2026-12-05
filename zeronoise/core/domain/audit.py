"""Pure domain heuristics for conservative token estimation and false-positive block scoring."""

from __future__ import annotations

from typing import Any

from zeronoise.core.domain.models import RuleEntry, normalize_domain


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
