"""Tests for Tier 0 fast rules, URL patterns, word boundaries, canonicalization, and semantic memory."""

from __future__ import annotations

from pathlib import Path

from tests.conftest import make_cluster_vector
from zeronoise.adapters.sqlite_store import SqliteDatabase, SqliteVectorStoreRepo
from zeronoise.config import load_defaults
from zeronoise.core.application.memory import SemanticMemoryService
from zeronoise.core.domain.models import Observation, canonicalize_url, hash_observation
from zeronoise.core.domain.scoring import check_domain, check_item, keyword_matches


CONFIG_DIR = Path(__file__).resolve().parents[1] / "config"


def test_domain_precedence_url_patterns_and_allowlist_protection() -> None:
    policy = load_defaults(CONFIG_DIR).policy.model_copy(deep=True)
    policy.domains.hard_block_domains = ["doubleclick.net"]
    policy.domains.blocked_domains = ["dzen.ru"]
    policy.domains.allowed_domains = ["docs.python.org", "github.com"]
    policy.domains.blocked_url_patterns = ["/shorts/", "/reels/"]
    policy.domains.blocked_keywords = ["реклама", "erid:", "шок"]

    assert check_domain("sub.doubleclick.net", policy).verdict == "BLOCK"
    assert check_domain("docs.python.org", policy).verdict == "ALLOW"
    assert check_domain("dzen.ru", policy).verdict == "BLOCK"

    gh = check_item(
        app_or_domain="github.com",
        url="https://github.com/user/shorts/adblock-study",
        title="Как работает реклама в вебе: разбор фильтров",
        snippet="",
        policy=policy,
    )
    assert gh is not None and gh.verdict == "ALLOW"

    short_feed = check_item(
        app_or_domain="portal.example",
        url="https://portal.example/reels/abc123",
        title="Short clip",
        snippet="",
        policy=policy,
    )
    assert short_feed is not None and short_feed.verdict == "BLOCK"


def test_keyword_word_boundaries() -> None:
    policy = load_defaults(CONFIG_DIR).policy.model_copy(deep=True)
    policy.domains.blocked_keywords = ["шок", "erid:"]

    for benign in ("Рецепт горячего шоколада", "Белый порошок для стирки", "Мешок картошки"):
        assert not keyword_matches("шок", benign)
        assert check_item(app_or_domain="site.example", url="", title=benign, snippet="", policy=policy) is None

    for noisy in ("ШОК! Вы не поверите!", "Обзор гаджета erid: 2VtzqABC"):
        res = check_item(app_or_domain="site.example", url="", title=noisy, snippet="", policy=policy)
        assert res is not None and res.verdict == "BLOCK"


def test_url_canonicalization_and_cache_hash_distinguishes_urls() -> None:
    u1 = canonicalize_url("https://www.portal.example/article?id=xyz123&utm_source=share&fbclid=999")
    u2 = canonicalize_url("https://portal.example/article?id=xyz123")
    assert u1 == u2

    obs1 = Observation(id="1", source="dom", app_or_domain="portal.example", url="https://portal.example/post?id=aaa", title="Статья")
    obs2 = Observation(id="2", source="mitm", app_or_domain="portal.example", url="https://portal.example/post?id=aaa", title="Статья")
    # dom and mitm share the canonical "web" cache bucket
    assert hash_observation("focus", obs1) == hash_observation("focus", obs2)

    obs3 = Observation(id="3", source="dom", app_or_domain="portal.example", url="https://portal.example/post?id=bbb", title="Статья")
    assert hash_observation("focus", obs1) != hash_observation("focus", obs3)


def test_semantic_memory_anti_collapse_and_undo(tmp_path) -> None:
    db = SqliteDatabase(tmp_path / "sem.db")
    repo = SqliteVectorStoreRepo(db)
    policy = load_defaults(CONFIG_DIR).policy
    mem = SemanticMemoryService(repo, dim=256)

    mem.add_entry(
        text="программирование и архитектура",
        domain_or_app="topic_seed",
        label="ALLOW",
        weight=1.0,
        origin="topic_seed",
        vec=make_cluster_vector("tech", 0.0),
    )
    for i in range(30):
        mem.add_entry(
            text=f"Шумный скандал номер {i}",
            domain_or_app="news.example",
            label="BLOCK",
            weight=2.0,
            origin="user",
            vec=make_cluster_vector("noise", (i % 5) * 0.02),
        )

    tech_res = mem.predict(make_cluster_vector("tech", 0.04), policy=policy)
    assert tech_res.verdict == "ALLOW"
    assert tech_res.noise_score <= policy.thresholds.semantic_allow

    cache_hit = mem.predict(make_cluster_vector("noise", 0.0), policy=policy)
    assert cache_hit.verdict == "BLOCK"
    assert cache_hit.layer == "semantic_cache"

    neutral_res = mem.predict(make_cluster_vector("neutral", 0.0), policy=policy)
    assert neutral_res.verdict == "UNCERTAIN"

    vid = mem.add_entry(
        text="Уникальная нейтральная тема",
        domain_or_app="site.example",
        label="ALLOW",
        weight=2.0,
        origin="user",
        vec=make_cluster_vector("neutral", 0.0),
    )
    reloaded = SemanticMemoryService(repo, dim=256)
    hit_after = reloaded.predict(make_cluster_vector("neutral", 0.0), policy=policy)
    assert hit_after.verdict == "ALLOW"
    assert hit_after.layer == "semantic_cache"

    assert reloaded.remove_entry(vid) is True
    after_undo = reloaded.predict(make_cluster_vector("neutral", 0.0), policy=policy)
    assert after_undo.verdict == "UNCERTAIN"
    db.close()
