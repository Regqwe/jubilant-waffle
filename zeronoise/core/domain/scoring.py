"""Pure Tier 0 deterministic rules, URL pattern checks, and bias-resistant Top-K semantic scoring."""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
import math
import re
import struct
from typing import TYPE_CHECKING, Iterable
import unicodedata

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


def _strip_scheme_www(raw_url: str) -> str:
    s = (raw_url or "").strip().lower()
    if "://" in s:
        s = s.split("://", 1)[1]
    if s.startswith("www."):
        s = s[4:]
    if len(s) > 1 and s.endswith("/"):
        s = s[:-1]
    return s


def normalize_url_pattern(pattern: str) -> str:
    raw = (pattern or "").strip().lower()
    if not raw:
        return ""
    if raw.startswith("/"):
        return raw
    return _strip_scheme_www(raw)


def url_pattern_matches(url: str, pattern: str) -> bool:
    """Matches full links, host+path prefixes, or path fragments (e.g. '/watch?v=...', 'youtube.com/@chan')."""
    raw_url = (url or "").strip()
    raw_pat = (pattern or "").strip().lower()
    if not raw_url or not raw_pat:
        return False
    if raw_pat.startswith("/"):
        return raw_pat in raw_url.lower()
    norm_pat = normalize_url_pattern(raw_pat)
    norm_url = _strip_scheme_www(raw_url)
    if not norm_pat or not norm_url:
        return False
    return norm_pat in norm_url


def is_app_allowed(app_or_process: str, allowed_apps: Iterable[str]) -> bool:
    """Returns True if app_or_process matches any excluded application."""
    if not app_or_process:
        return False
    return any(app_matches(app_or_process, app) for app in allowed_apps)


def check_domain(domain_or_url: str, policy: PolicyConfig) -> FastVerdict:
    """Checks domain precedence: allowed_domains (short-circuit) -> hard_block_domains -> blocked_domains."""
    domain = normalize_domain(domain_or_url)
    if not domain:
        return FastVerdict("UNKNOWN", "", "")

    for allowed in policy.domains.allowed_domains:
        if domain_matches(domain, allowed):
            return FastVerdict("ALLOW", "белый список", f"Разрешённый домен: {allowed}")

    for hard in policy.domains.hard_block_domains:
        if domain_matches(domain, hard):
            return FastVerdict("BLOCK", "рекламная/трекерная сеть", f"Домен трекера/рекламы: {hard}")

    for blocked in policy.domains.blocked_domains:
        if domain_matches(domain, blocked):
            return FastVerdict("BLOCK", "шумовой/новостной домен", f"Домен в чёрном списке: {blocked}")

    return FastVerdict("UNKNOWN", "", "")


_INVISIBLE_CHARS_RE = re.compile(r"[\u00ad\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]+")
_CYRILLIC_RE = re.compile(r"[а-яё]", re.IGNORECASE)
_WORD_TOKEN_RE = re.compile(r"[a-zа-яё0-9_]+", re.IGNORECASE)
_LATIN_TO_CYRILLIC = str.maketrans(
    {
        "a": "а",
        "b": "в",
        "c": "с",
        "e": "е",
        "h": "н",
        "k": "к",
        "m": "м",
        "o": "о",
        "p": "р",
        "t": "т",
        "x": "х",
        "y": "у",
    }
)


def _deobfuscate_word(match: re.Match[str]) -> str:
    tok = match.group(0)
    # Only map Latin lookalikes to Cyrillic inside mixed Cyrillic tokens (preserves pure English words)
    if _CYRILLIC_RE.search(tok):
        return tok.translate(_LATIN_TO_CYRILLIC)
    return tok


def normalize_trigger_text(text: str) -> str:
    """Normalizes NFKC, invisible zero-width chars, ё->е, and Latin-in-Cyrillic homoglyphs."""
    if not text:
        return ""
    norm = unicodedata.normalize("NFKC", text)
    norm = _INVISIBLE_CHARS_RE.sub("", norm)
    norm = norm.lower().replace("ё", "е")
    return _WORD_TOKEN_RE.sub(_deobfuscate_word, norm)


@lru_cache(maxsize=512)
def _compile_single_term(term: str) -> re.Pattern[str]:
    norm = normalize_trigger_text(term).strip()
    parts = [re.escape(p) for p in norm.split("*")]
    body = r"\w*".join(parts)
    starts_wild = norm.startswith("*")
    ends_wild = norm.endswith("*")
    first_ch = norm.lstrip("*")[:1]
    last_ch = norm.rstrip("*")[-1:]
    prefix = "" if starts_wild else (r"(?<!\w)" if first_ch and (first_ch.isalnum() or first_ch == "_") else "")
    suffix = "" if ends_wild else (r"(?!\w)" if last_ch and (last_ch.isalnum() or last_ch == "_") else "")
    return re.compile(f"{prefix}{body}{suffix}", re.IGNORECASE | re.UNICODE)


@lru_cache(maxsize=512)
def _compile_keyword_rule(keyword: str) -> tuple[tuple[re.Pattern[str], ...], tuple[re.Pattern[str], ...]]:
    """Parses smart L0 trigger syntax: wildcards (*), compound AND (+), and context exclusions ( -term)."""
    raw = (keyword or "").strip()
    if not raw:
        return (), ()

    # Split off trailing whitespace-prefixed exclusion tokens: "ставк* -цб -ипотек*"
    neg_terms: list[str] = []
    pos_tokens: list[str] = []
    for piece in re.split(r"\s+", raw):
        if len(piece) >= 2 and piece.startswith("-") and not piece.startswith("--") and pos_tokens:
            neg_terms.append(piece[1:])
        else:
            pos_tokens.append(piece)

    pos_str = " ".join(pos_tokens).strip()
    pos_groups = [g.strip() for g in pos_str.split("+") if g.strip()]
    pos_patterns = tuple(_compile_single_term(g) for g in pos_groups if g)
    neg_patterns = tuple(_compile_single_term(n) for n in neg_terms if n)
    return pos_patterns, neg_patterns


def keyword_matches(keyword: str, text: str) -> bool:
    kw = (keyword or "").strip()
    if not kw or not text:
        return False
    pos_patterns, neg_patterns = _compile_keyword_rule(kw)
    if not pos_patterns:
        return False
    norm_text = normalize_trigger_text(text)
    if not all(p.search(norm_text) is not None for p in pos_patterns):
        return False
    if neg_patterns and any(p.search(norm_text) is not None for p in neg_patterns):
        return False
    return True


def _normalize_app_name(name: str) -> str:
    raw = (name or "").strip().lower()
    if raw.endswith(".exe"):
        raw = raw[:-4]
    return raw


def app_matches(app_or_process: str, rule_app: str) -> bool:
    """Case-insensitive process match supporting both 'Discord.exe' and 'discord'."""
    target = _normalize_app_name(app_or_process)
    pat = _normalize_app_name(rule_app)
    if not target or not pat:
        return False
    return target == pat


@lru_cache(maxsize=256)
def _compile_title_regex(pattern: str) -> re.Pattern[str] | None:
    clean = (pattern or "").strip()
    if not clean:
        return None
    try:
        return re.compile(clean, re.IGNORECASE | re.UNICODE)
    except re.error:
        return re.compile(re.escape(clean), re.IGNORECASE | re.UNICODE)


def title_regex_matches(pattern: str, text: str) -> bool:
    if not pattern or not text:
        return False
    rx = _compile_title_regex(pattern)
    if rx is None:
        return False
    return rx.search(text) is not None


def match_window_policy(
    *,
    process_name: str,
    title: str,
    blocked_apps: list[str] | tuple[str, ...] = (),
    blocked_title_regexes: list[str] | tuple[str, ...] = (),
    blocked_channels: list[str] | tuple[str, ...] = (),
    allowed_apps: list[str] | tuple[str, ...] = (),
) -> tuple[str, str] | None:
    """Deterministic L0 check for a foreground Windows window (returns (kind, matched_rule) or None)."""
    proc = (process_name or "").strip()
    ttl = (title or "").strip()
    # Never self-block ZeroNoise's own shell window
    if "zeronoise deck" in ttl.lower():
        return None
    if is_app_allowed(proc, allowed_apps):
        return None
    for app in blocked_apps:
        if app_matches(proc, app):
            return ("blocked_app", app.strip())
    if ttl:
        for pat in blocked_title_regexes:
            if title_regex_matches(pat, ttl):
                return ("blocked_title_regex", pat.strip())
        for ch in blocked_channels:
            if keyword_matches(ch, ttl):
                return ("blocked_channel", ch.strip())
    return None


def check_item(
    *,
    app_or_domain: str,
    url: str,
    title: str,
    snippet: str,
    policy: PolicyConfig,
) -> FastVerdict | None:
    """Runs Tier 0 deterministic rules: exclusions (apps -> URLs -> domains) -> blocked_apps -> domains -> URLs -> title/channels/keywords."""
    if app_or_domain and is_app_allowed(app_or_domain, policy.domains.allowed_apps):
        return FastVerdict("ALLOW", "исключение (приложение)", f"Исключённое приложение: {app_or_domain.strip()}")

    if url:
        for pat in policy.domains.allowed_url_patterns:
            if url_pattern_matches(url, pat):
                return FastVerdict("ALLOW", "исключение (URL)", f"Исключённая ссылка: {pat.strip()}")

    dom_check = check_domain(url or app_or_domain, policy)
    if dom_check.verdict == "ALLOW":
        return dom_check

    if app_or_domain:
        for app in policy.domains.blocked_apps:
            if app_matches(app_or_domain, app):
                return FastVerdict("BLOCK", "заблокированное приложение", f"Приложение: {app.strip()}")

    if dom_check.verdict == "BLOCK":
        return dom_check

    low_url = (url or "").lower()
    if low_url:
        for pat in policy.domains.blocked_url_patterns:
            cleaned = pat.strip().lower()
            if cleaned and cleaned in low_url:
                return FastVerdict("BLOCK", "короткие ленты / URL-паттерн", f"URL-паттерн: {pat.strip()}")

    title_text = (title or "").strip()
    if title_text:
        for pat in policy.domains.blocked_title_regexes:
            if title_regex_matches(pat, title_text):
                return FastVerdict("BLOCK", "заголовок окна/страницы", f"Regex заголовка: «{pat.strip()}»")

    haystack = f"{title or ''} {snippet or ''}".strip()
    channel_haystack = f"{haystack} {url or ''}".strip()
    if channel_haystack:
        for ch in policy.domains.blocked_channels:
            if keyword_matches(ch, channel_haystack):
                return FastVerdict("BLOCK", "заблокированный канал/автор", f"Канал/автор: «{ch.strip()}»")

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
            # Distilled ALLOW examples may only short-circuit near-exact cache hits (>= semantic_cache),
            # never broad semantic neighborhoods (prevents one benign message/button from blinding the filter).
            if rec.origin == "ai_distill" and rec.label == "ALLOW":
                continue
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
