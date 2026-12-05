"""Pure Tier 0 deterministic rules, URL pattern checks, and bias-resistant Top-K semantic scoring."""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
import math
import re
import struct
from typing import TYPE_CHECKING

from zeronoise.core.domain.models import normalize_domain

if TYPE_CHECKING:
    from zeronoise.config import PolicyConfig


HALF_LIFE_USER_SEC = 180.0 * 86400.0
HALF_LIFE_DISTILL_SEC = 30.0 * 86400.0


@dataclass(frozen=True)
class FastVerdict:
    verdict: str  # "BLOCK" | "ALLOW" | "UNKNOWN"
    category: str
    reason: str


@dataclass(frozen=True)
class VectorRecord:
    id: int
    ts: float
    text: str
    domain_or_app: str
    label: str  # "BLOCK" | "ALLOW"
    weight: float
    origin: str  # "topic_seed" | "user" | "ai_distill"
    vec: tuple[float, ...]


@dataclass(frozen=True)
class SemanticVerdict:
    verdict: str  # "BLOCK" | "ALLOW" | "UNCERTAIN"
    noise_score: float
    confidence: float
    category: str
    reason: str
    layer: str  # "semantic_cache" | "semantic_memory"


def domain_matches(domain: str, pattern: str) -> bool:
    pat = normalize_domain(pattern)
    if not pat or not domain:
        return False
    return domain == pat or domain.endswith("." + pat)


def check_domain(domain_or_url: str, policy: PolicyConfig) -> FastVerdict:
    """Checks domain precedence: hard_block_domains -> allowed_domains -> blocked_domains."""
    domain = normalize_domain(domain_or_url)
    if not domain:
        return FastVerdict("UNKNOWN", "", "")

    for hard in policy.domains.hard_block_domains:
        if domain_matches(domain, hard):
            return FastVerdict("BLOCK", "рекламная/трекерная сеть", f"Домен трекера/рекламы: {hard}")

    for allowed in policy.domains.allowed_domains:
        if domain_matches(domain, allowed):
            return FastVerdict("ALLOW", "белый список", f"Разрешённый домен: {allowed}")

    for blocked in policy.domains.blocked_domains:
        if domain_matches(domain, blocked):
            return FastVerdict("BLOCK", "шумовой/новостной домен", f"Домен в чёрном списке: {blocked}")

    return FastVerdict("UNKNOWN", "", "")


@lru_cache(maxsize=512)
def _compile_keyword_pattern(keyword: str) -> re.Pattern[str]:
    escaped = re.escape(keyword)
    prefix = r"(?<!\w)" if keyword[0].isalnum() or keyword[0] == "_" else ""
    suffix = r"(?!\w)" if keyword[-1].isalnum() or keyword[-1] == "_" else ""
    return re.compile(f"{prefix}{escaped}{suffix}", re.IGNORECASE | re.UNICODE)


def keyword_matches(keyword: str, text: str) -> bool:
    kw = (keyword or "").strip()
    if not kw or not text:
        return False
    return _compile_keyword_pattern(kw).search(text) is not None


def check_item(
    *,
    app_or_domain: str,
    url: str,
    title: str,
    snippet: str,
    policy: PolicyConfig,
) -> FastVerdict | None:
    """Runs Tier 0 deterministic rules: domain precedence -> URL patterns -> word-boundary keywords."""
    dom_check = check_domain(url or app_or_domain, policy)
    if dom_check.verdict in {"BLOCK", "ALLOW"}:
        return dom_check

    low_url = (url or "").lower()
    if low_url:
        for pat in policy.domains.blocked_url_patterns:
            cleaned = pat.strip().lower()
            if cleaned and cleaned in low_url:
                return FastVerdict("BLOCK", "короткие ленты / URL-паттерн", f"URL-паттерн: {pat.strip()}")

    haystack = f"{title or ''} {snippet or ''}".strip()
    if haystack:
        for kw in policy.domains.blocked_keywords:
            if keyword_matches(kw, haystack):
                return FastVerdict("BLOCK", "маркер шума", f"Ключевое слово: «{kw.strip()}»")

    return None


def l2_normalize(values: list[float] | tuple[float, ...]) -> list[float]:
    norm = math.sqrt(sum(v * v for v in values))
    if norm <= 1e-12:
        return [0.0 for _ in values]
    return [v / norm for v in values]


def dot_product(a: list[float] | tuple[float, ...], b: list[float] | tuple[float, ...]) -> float:
    return sum(x * y for x, y in zip(a, b))


def pack_vector(vec: list[float] | tuple[float, ...]) -> bytes:
    return struct.pack(f"{len(vec)}f", *vec)


def unpack_vector(blob: bytes, dim: int) -> tuple[float, ...]:
    return struct.unpack(f"{dim}f", blob)


def _decay_factor(origin: str, age_sec: float) -> float:
    if origin == "topic_seed" or age_sec <= 0.0:
        return 1.0
    half_life = HALF_LIFE_USER_SEC if origin == "user" else HALF_LIFE_DISTILL_SEC
    return 0.5 ** (age_sec / half_life)


def _weighted_class_similarity(neighbors: list[tuple[float, float]]) -> float:
    """Normalized weighted average similarity (prevents count collapse from one-sided feedback)."""
    if not neighbors:
        return 0.0
    num = 0.0
    den = 0.0
    for sim, eff_weight in neighbors:
        w = eff_weight * max(0.01, sim - 0.40)
        num += w * sim
        den += w
    return num / den if den > 1e-12 else 0.0


def score_vector_against_records(
    vec: list[float],
    records: list[VectorRecord],
    *,
    policy: PolicyConfig,
    now: float,
) -> SemanticVerdict:
    norm_vec = l2_normalize(vec)
    if not records:
        return SemanticVerdict(
            verdict="UNCERTAIN",
            noise_score=0.5,
            confidence=0.2,
            category="пустая память",
            reason="Векторная память пуста",
            layer="semantic_memory",
        )

    best_cache_rec: VectorRecord | None = None
    best_cache_sim = -1.0
    block_candidates: list[tuple[float, float]] = []
    allow_candidates: list[tuple[float, float]] = []

    for rec in records:
        sim = dot_product(norm_vec, rec.vec)
        if rec.origin in {"user", "ai_distill"} and sim > best_cache_sim:
            best_cache_sim = sim
            best_cache_rec = rec

        if sim >= 0.55:
            eff_w = rec.weight * _decay_factor(rec.origin, now - rec.ts)
            if rec.label == "BLOCK":
                block_candidates.append((sim, eff_w))
            else:
                allow_candidates.append((sim, eff_w))

    if best_cache_rec is not None and best_cache_sim >= policy.thresholds.semantic_cache:
        is_block = best_cache_rec.label == "BLOCK"
        return SemanticVerdict(
            verdict="BLOCK" if is_block else "ALLOW",
            noise_score=0.92 if is_block else 0.08,
            confidence=round(min(0.98, best_cache_sim), 3),
            category="семантический кэш",
            reason=f"Семантический кэш ({best_cache_sim:.2f}): похоже на «{best_cache_rec.text[:60]}»",
            layer="semantic_cache",
        )

    block_candidates.sort(key=lambda item: item[0], reverse=True)
    allow_candidates.sort(key=lambda item: item[0], reverse=True)
    top_block = block_candidates[:5]
    top_allow = allow_candidates[:5]

    block_sim = _weighted_class_similarity(top_block)
    allow_sim = _weighted_class_similarity(top_allow)
    max_block = top_block[0][0] if top_block else 0.0
    max_allow = top_allow[0][0] if top_allow else 0.0
    peak = max(max_block, max_allow)

    margin = block_sim - allow_sim
    if policy.mode == "balanced":
        margin -= 0.05

    noise_score = round(1.0 / (1.0 + math.exp(-7.0 * margin)), 3)
    confidence = round(min(0.96, 0.25 + 0.55 * peak + 0.20 * min(1.0, abs(margin) * 2.5)), 3)

    if peak < 0.58:
        return SemanticVerdict(
            verdict="UNCERTAIN",
            noise_score=noise_score,
            confidence=confidence,
            category="серая зона",
            reason=f"Низкое сходство с известными темами (peak={peak:.2f})",
            layer="semantic_memory",
        )

    if noise_score >= policy.thresholds.semantic_block and confidence >= policy.thresholds.semantic_min_confidence:
        return SemanticVerdict(
            verdict="BLOCK",
            noise_score=noise_score,
            confidence=confidence,
            category="шум (SemanticMemory)",
            reason=f"Семантика ближе к шуму (block={block_sim:.2f}, allow={allow_sim:.2f})",
            layer="semantic_memory",
        )

    if noise_score <= policy.thresholds.semantic_allow and confidence >= policy.thresholds.semantic_min_confidence:
        return SemanticVerdict(
            verdict="ALLOW",
            noise_score=noise_score,
            confidence=confidence,
            category="полезное (SemanticMemory)",
            reason=f"Семантика ближе к полезным темам (allow={allow_sim:.2f}, block={block_sim:.2f})",
            layer="semantic_memory",
        )

    return SemanticVerdict(
        verdict="UNCERTAIN",
        noise_score=noise_score,
        confidence=confidence,
        category="серая зона",
        reason=f"Серая зона (noise={noise_score:.2f}, conf={confidence:.2f})",
        layer="semantic_memory",
    )
