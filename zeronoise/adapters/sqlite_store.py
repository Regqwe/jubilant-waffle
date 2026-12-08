"""SQLite WAL database and repository implementations (cache, events, vectors, rules, proposals, digest, backups)."""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3
import threading
import time
from typing import Any

from zeronoise.core.domain.models import (
    AgentChatMessage,
    BudgetUsageRow,
    InspectionSample,
    NotificationDigestEntry,
    PendingReviewItem,
    RegistrySnapshot,
    RuleEntry,
    RuleKind,
    RuleProposal,
    normalize_domain,
)


class SqliteDatabase:
    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.RLock()
        self.conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self.lock:
            self.conn.executescript(
                """
                PRAGMA journal_mode=WAL;
                PRAGMA synchronous=NORMAL;
                PRAGMA busy_timeout=5000;

                CREATE TABLE IF NOT EXISTS decision_cache (
                    content_hash TEXT PRIMARY KEY,
                    verdict TEXT NOT NULL,
                    noise_score REAL NOT NULL,
                    confidence REAL NOT NULL,
                    category TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    layer TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_cache_expires ON decision_cache(expires_at);

                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    source TEXT NOT NULL,
                    app_or_domain TEXT NOT NULL,
                    url TEXT NOT NULL,
                    title TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    action TEXT NOT NULL,
                    noise_score REAL NOT NULL,
                    confidence REAL NOT NULL,
                    category TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    engine_layer TEXT NOT NULL,
                    cache_hit INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
                CREATE INDEX IF NOT EXISTS idx_events_layer ON events(engine_layer);
                CREATE INDEX IF NOT EXISTS idx_events_action ON events(action);

                CREATE TABLE IF NOT EXISTS semantic_vectors (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts REAL NOT NULL,
                    text TEXT NOT NULL,
                    domain_or_app TEXT NOT NULL,
                    label TEXT NOT NULL,
                    weight REAL NOT NULL,
                    origin TEXT NOT NULL,
                    dim INTEGER NOT NULL,
                    vector BLOB NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_vec_origin ON semantic_vectors(origin);
                CREATE INDEX IF NOT EXISTS idx_vec_label ON semantic_vectors(label);
                CREATE INDEX IF NOT EXISTS idx_vec_dim ON semantic_vectors(dim);
                CREATE INDEX IF NOT EXISTS idx_vec_ts ON semantic_vectors(ts);

                CREATE TABLE IF NOT EXISTS model_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS rules (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    kind TEXT NOT NULL,
                    value TEXT NOT NULL,
                    origin TEXT NOT NULL,
                    confidence REAL NOT NULL,
                    reason TEXT NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    created_at REAL NOT NULL,
                    UNIQUE(kind, value)
                );
                CREATE INDEX IF NOT EXISTS idx_rules_enabled ON rules(enabled);

                CREATE TABLE IF NOT EXISTS pending_review (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    content_hash TEXT NOT NULL UNIQUE,
                    source TEXT NOT NULL,
                    app_or_domain TEXT NOT NULL,
                    url TEXT NOT NULL,
                    title TEXT NOT NULL,
                    snippet TEXT NOT NULL,
                    noise_score REAL NOT NULL,
                    confidence REAL NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending',
                    created_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_pending_status ON pending_review(status);

                CREATE TABLE IF NOT EXISTS rule_proposals (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    pending_id INTEGER,
                    action TEXT NOT NULL,
                    rule_kind TEXT NOT NULL,
                    rule_value TEXT NOT NULL,
                    confidence REAL NOT NULL,
                    reason TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending',
                    applied_rule_id INTEGER,
                    created_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_proposals_status ON rule_proposals(status);

                CREATE TABLE IF NOT EXISTS notifications_digest (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    native_id INTEGER NOT NULL,
                    app_id TEXT NOT NULL,
                    app_name TEXT NOT NULL,
                    title TEXT NOT NULL,
                    body TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    action TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    dismissed INTEGER NOT NULL DEFAULT 0,
                    created_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_notif_ts ON notifications_digest(created_at);

                CREATE TABLE IF NOT EXISTS hygiene_backups (
                    tweak_id TEXT PRIMARY KEY,
                    existed INTEGER NOT NULL,
                    value_type TEXT NOT NULL DEFAULT '',
                    value_json TEXT NOT NULL DEFAULT 'null',
                    saved_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS agent_messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    role TEXT NOT NULL,
                    content TEXT NOT NULL,
                    tool_calls_json TEXT NOT NULL DEFAULT '[]',
                    ts REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS daily_budget_usage (
                    day_utc TEXT NOT NULL,
                    provider TEXT NOT NULL,
                    model TEXT NOT NULL,
                    input_tokens INTEGER NOT NULL DEFAULT 0,
                    output_tokens INTEGER NOT NULL DEFAULT 0,
                    thinking_tokens INTEGER NOT NULL DEFAULT 0,
                    vision_crops INTEGER NOT NULL DEFAULT 0,
                    calls_count INTEGER NOT NULL DEFAULT 0,
                    blocked_calls INTEGER NOT NULL DEFAULT 0,
                    estimated_usd REAL NOT NULL DEFAULT 0.0,
                    updated_at REAL NOT NULL DEFAULT 0.0,
                    PRIMARY KEY (day_utc, provider, model)
                );

                CREATE TABLE IF NOT EXISTS inspection_samples (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    process_name TEXT NOT NULL,
                    window_title TEXT NOT NULL,
                    hwnd INTEGER NOT NULL DEFAULT 0,
                    rx REAL NOT NULL,
                    ry REAL NOT NULL,
                    rw REAL NOT NULL,
                    rh REAL NOT NULL,
                    pixel_x INTEGER NOT NULL DEFAULT 0,
                    pixel_y INTEGER NOT NULL DEFAULT 0,
                    pixel_w INTEGER NOT NULL DEFAULT 0,
                    pixel_h INTEGER NOT NULL DEFAULT 0,
                    uia_name TEXT NOT NULL DEFAULT '',
                    uia_control_type TEXT NOT NULL DEFAULT '',
                    uia_automation_id TEXT NOT NULL DEFAULT '',
                    note TEXT NOT NULL DEFAULT '',
                    crop_b64 TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'new',
                    created_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_insp_status ON inspection_samples(status);
                """
            )
            self._ensure_column_locked("events", "audit_status", "TEXT NOT NULL DEFAULT ''")
            self._ensure_column_locked("pending_review", "hit_count", "INTEGER NOT NULL DEFAULT 1")
            self._ensure_column_locked("pending_review", "last_seen_at", "REAL NOT NULL DEFAULT 0.0")
            self.conn.commit()

    def _ensure_column_locked(self, table: str, column: str, ddl_type: str) -> None:
        cols = {row[1] for row in self.conn.execute(f"PRAGMA table_info({table})").fetchall()}
        if column not in cols:
            self.conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl_type}")

    def close(self) -> None:
        with self.lock:
            self.conn.close()


class SqliteDecisionCacheRepo:
    def __init__(self, db: SqliteDatabase, *, max_rows: int = 20000) -> None:
        self.db = db
        self.max_rows = max_rows
        self._writes = 0

    def get(self, content_hash: str) -> dict[str, Any] | None:
        now = time.time()
        with self.db.lock:
            row = self.db.conn.execute(
                "SELECT * FROM decision_cache WHERE content_hash = ? AND expires_at > ?",
                (content_hash, now),
            ).fetchone()
            return dict(row) if row else None

    def get_many(self, content_hashes: list[str]) -> dict[str, dict[str, Any]]:
        if not content_hashes:
            return {}
        now = time.time()
        unique = list(dict.fromkeys(content_hashes))
        out: dict[str, dict[str, Any]] = {}
        with self.db.lock:
            for start in range(0, len(unique), 200):
                chunk = unique[start : start + 200]
                placeholders = ",".join("?" for _ in chunk)
                rows = self.db.conn.execute(
                    f"SELECT * FROM decision_cache WHERE content_hash IN ({placeholders}) AND expires_at > ?",
                    (*chunk, now),
                ).fetchall()
                for row in rows:
                    d = dict(row)
                    out[str(d["content_hash"])] = d
        return out

    def put(
        self,
        *,
        content_hash: str,
        verdict: str,
        noise_score: float,
        confidence: float,
        category: str,
        reason: str,
        layer: str,
        ttl_sec: int,
    ) -> None:
        self.put_many(
            [
                {
                    "content_hash": content_hash,
                    "verdict": verdict,
                    "noise_score": noise_score,
                    "confidence": confidence,
                    "category": category,
                    "reason": reason,
                    "layer": layer,
                    "ttl_sec": ttl_sec,
                }
            ]
        )

    def put_many(self, rows: list[dict[str, Any]]) -> None:
        if not rows:
            return
        now = time.time()
        params = [
            (
                str(r["content_hash"]),
                str(r["verdict"]),
                float(r["noise_score"]),
                float(r["confidence"]),
                str(r["category"])[:80],
                str(r["reason"])[:240],
                str(r["layer"])[:40],
                now,
                now + max(1, int(r["ttl_sec"])),
            )
            for r in rows
        ]
        with self.db.lock:
            self.db.conn.executemany(
                """
                INSERT INTO decision_cache
                    (content_hash, verdict, noise_score, confidence, category, reason, layer, created_at, expires_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(content_hash) DO UPDATE SET
                    verdict=excluded.verdict,
                    noise_score=excluded.noise_score,
                    confidence=excluded.confidence,
                    category=excluded.category,
                    reason=excluded.reason,
                    layer=excluded.layer,
                    created_at=excluded.created_at,
                    expires_at=excluded.expires_at
                """,
                params,
            )
            prev_writes = self._writes
            self._writes += len(params)
            if (prev_writes // 100) != (self._writes // 100):
                self._prune_locked(now)
            self.db.conn.commit()

    def _prune_locked(self, now: float) -> None:
        self.db.conn.execute("DELETE FROM decision_cache WHERE expires_at <= ?", (now,))
        count = self.db.conn.execute("SELECT COUNT(*) FROM decision_cache").fetchone()[0]
        if count > self.max_rows:
            excess = count - self.max_rows
            self.db.conn.execute(
                """
                DELETE FROM decision_cache
                WHERE content_hash IN (
                    SELECT content_hash FROM decision_cache ORDER BY created_at ASC LIMIT ?
                )
                """,
                (excess,),
            )

    def clear(self) -> int:
        with self.db.lock:
            cur = self.db.conn.execute("DELETE FROM decision_cache")
            self.db.conn.commit()
            return cur.rowcount


class SqliteEventLogRepo:
    def __init__(self, db: SqliteDatabase, *, max_events: int = 10000) -> None:
        self.db = db
        self.max_events = max_events
        self._writes = 0

    def log(
        self,
        *,
        source: str,
        app_or_domain: str,
        url: str,
        title: str,
        verdict: str,
        action: str,
        noise_score: float,
        confidence: float,
        category: str,
        reason: str,
        engine_layer: str,
        cache_hit: bool,
    ) -> None:
        self.log_many(
            [
                {
                    "source": source,
                    "app_or_domain": app_or_domain,
                    "url": url,
                    "title": title,
                    "verdict": verdict,
                    "action": action,
                    "noise_score": noise_score,
                    "confidence": confidence,
                    "category": category,
                    "reason": reason,
                    "engine_layer": engine_layer,
                    "cache_hit": cache_hit,
                }
            ]
        )

    def log_many(self, rows: list[dict[str, Any]]) -> None:
        if not rows:
            return
        now = time.time()
        params = [
            (
                now,
                str(r["source"])[:32],
                str(r["app_or_domain"])[:160],
                str(r["url"])[:500],
                str(r["title"])[:300],
                str(r["verdict"])[:16],
                str(r["action"])[:32],
                float(r["noise_score"]),
                float(r["confidence"]),
                str(r["category"])[:80],
                str(r["reason"])[:240],
                str(r["engine_layer"])[:40],
                1 if r.get("cache_hit") else 0,
            )
            for r in rows
        ]
        with self.db.lock:
            self.db.conn.executemany(
                """
                INSERT INTO events
                    (ts, source, app_or_domain, url, title, verdict, action, noise_score, confidence, category, reason, engine_layer, cache_hit)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                params,
            )
            prev_writes = self._writes
            self._writes += len(params)
            if (prev_writes // 100) != (self._writes // 100):
                count = self.db.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
                if count > self.max_events:
                    self.db.conn.execute(
                        "DELETE FROM events WHERE id IN (SELECT id FROM events ORDER BY id ASC LIMIT ?)",
                        (count - self.max_events,),
                    )
            self.db.conn.commit()

    def recent(self, limit: int = 50) -> list[dict[str, Any]]:
        with self.db.lock:
            rows = self.db.conn.execute(
                "SELECT * FROM events ORDER BY id DESC LIMIT ?",
                (max(1, min(limit, 500)),),
            ).fetchall()
            return [dict(r) for r in rows]

    def stats(self) -> dict[str, Any]:
        now = time.time()
        with self.db.lock:
            total_events = self.db.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            blocked_events = self.db.conn.execute(
                "SELECT COUNT(*) FROM events WHERE action != 'ALLOW'"
            ).fetchone()[0]
            cache_hits = self.db.conn.execute(
                "SELECT COUNT(*) FROM events WHERE cache_hit = 1"
            ).fetchone()[0]
            cache_size = self.db.conn.execute(
                "SELECT COUNT(*) FROM decision_cache WHERE expires_at > ?",
                (now,),
            ).fetchone()[0]
            by_layer = {
                row["engine_layer"]: row["cnt"]
                for row in self.db.conn.execute(
                    "SELECT engine_layer, COUNT(*) AS cnt FROM events GROUP BY engine_layer"
                ).fetchall()
            }
            vec_by_origin = {
                row["origin"]: row["cnt"]
                for row in self.db.conn.execute(
                    "SELECT origin, COUNT(*) AS cnt FROM semantic_vectors GROUP BY origin"
                ).fetchall()
            }
            return {
                "total_events": total_events,
                "blocked_events": blocked_events,
                "allowed_events": total_events - blocked_events,
                "cache_hits": cache_hits,
                "cache_size": cache_size,
                "vectors_total": sum(vec_by_origin.values()),
                "vectors_user": vec_by_origin.get("user", 0),
                "vectors_distill": vec_by_origin.get("ai_distill", 0),
                "vectors_topic": vec_by_origin.get("topic_seed", 0),
                "by_layer": by_layer,
            }

    def list_blocks(self, *, limit: int = 150, include_resolved: bool = False) -> list[dict[str, Any]]:
        with self.db.lock:
            lim = max(1, min(int(limit), 500))
            if include_resolved:
                rows = self.db.conn.execute(
                    "SELECT * FROM events WHERE verdict = 'BLOCK' ORDER BY id DESC LIMIT ?",
                    (lim,),
                ).fetchall()
            else:
                rows = self.db.conn.execute(
                    "SELECT * FROM events WHERE verdict = 'BLOCK' AND (audit_status IS NULL OR audit_status = '') ORDER BY id DESC LIMIT ?",
                    (lim,),
                ).fetchall()
            return [dict(r) for r in rows]

    def get_event(self, event_id: int) -> dict[str, Any] | None:
        with self.db.lock:
            row = self.db.conn.execute("SELECT * FROM events WHERE id = ?", (int(event_id),)).fetchone()
            return dict(row) if row else None

    def set_audit_status(self, event_id: int, status: str) -> bool:
        with self.db.lock:
            cur = self.db.conn.execute(
                "UPDATE events SET audit_status = ? WHERE id = ?",
                ((status or "")[:32], int(event_id)),
            )
            self.db.conn.commit()
            return cur.rowcount > 0

    def domain_allow_counts(self, limit: int = 500) -> dict[str, int]:
        with self.db.lock:
            rows = self.db.conn.execute(
                "SELECT app_or_domain, COUNT(*) AS cnt FROM events WHERE verdict = 'ALLOW' GROUP BY app_or_domain LIMIT ?",
                (max(1, min(int(limit), 2000)),),
            ).fetchall()
            counts: dict[str, int] = {}
            for r in rows:
                raw = str(r["app_or_domain"] or "").strip()
                dom = normalize_domain(raw) or raw.lower()
                if dom:
                    counts[dom] = counts.get(dom, 0) + int(r["cnt"])
            return counts

    def layer_funnel_stats(self) -> dict[str, Any]:
        with self.db.lock:
            rows = self.db.conn.execute(
                "SELECT engine_layer, verdict, COUNT(*) AS cnt FROM events GROUP BY engine_layer, verdict"
            ).fetchall()
            funnel = {
                "l0_local": {"total": 0, "allow": 0, "block": 0},
                "l1_decision": {"total": 0, "allow": 0, "block": 0},
                "l2_generative": {"total": 0, "allow": 0, "block": 0},
                "deferred": {"total": 0, "allow": 0, "block": 0},
                "local_only": {"total": 0, "allow": 0, "block": 0},
            }
            for r in rows:
                layer = str(r["engine_layer"] or "")
                cnt = int(r["cnt"])
                is_block = str(r["verdict"]) == "BLOCK"
                if layer == "local_only_budget":
                    bucket = "local_only"
                elif layer in {"deferred", "deferred_batch", "fallback_offline"}:
                    bucket = "deferred"
                elif ":decision" in layer or ":vision" in layer or ":llm" in layer:
                    bucket = "l1_decision"
                elif ":text" in layer:
                    bucket = "l2_generative"
                else:
                    bucket = "l0_local"
                funnel[bucket]["total"] += cnt
                if is_block:
                    funnel[bucket]["block"] += cnt
                else:
                    funnel[bucket]["allow"] += cnt
            return funnel

    def clear_all(self) -> int:
        with self.db.lock:
            cur = self.db.conn.execute("DELETE FROM events")
            self.db.conn.commit()
            return cur.rowcount


class SqliteVectorStoreRepo:
    def __init__(self, db: SqliteDatabase) -> None:
        self.db = db

    def add(
        self,
        *,
        text: str,
        domain_or_app: str,
        label: str,
        weight: float,
        origin: str,
        dim: int,
        vector_blob: bytes,
    ) -> int:
        with self.db.lock:
            cur = self.db.conn.execute(
                """
                INSERT INTO semantic_vectors
                    (ts, text, domain_or_app, label, weight, origin, dim, vector)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    time.time(),
                    text[:500],
                    domain_or_app[:160],
                    label,
                    float(weight),
                    origin,
                    int(dim),
                    vector_blob,
                ),
            )
            self.db.conn.commit()
            return int(cur.lastrowid)

    def list_by_dim(self, dim: int) -> list[dict[str, Any]]:
        with self.db.lock:
            rows = self.db.conn.execute(
                "SELECT * FROM semantic_vectors WHERE dim = ? ORDER BY id ASC",
                (dim,),
            ).fetchall()
            return [dict(r) for r in rows]

    def list_user_entries_other_dim(self, dim: int, *, limit: int = 500) -> list[dict[str, Any]]:
        with self.db.lock:
            rows = self.db.conn.execute(
                """
                SELECT id, ts, text, domain_or_app, label, weight, origin, dim
                FROM semantic_vectors
                WHERE origin = 'user' AND dim != ?
                ORDER BY id DESC
                LIMIT ?
                """,
                (int(dim), max(1, min(int(limit), 2000))),
            ).fetchall()
            return [dict(r) for r in rows]

    def delete(self, vector_id: int) -> bool:
        with self.db.lock:
            cur = self.db.conn.execute("DELETE FROM semantic_vectors WHERE id = ?", (vector_id,))
            self.db.conn.commit()
            return cur.rowcount > 0

    def delete_by_origin(self, origin: str) -> int:
        with self.db.lock:
            cur = self.db.conn.execute("DELETE FROM semantic_vectors WHERE origin = ?", (origin,))
            self.db.conn.commit()
            return cur.rowcount

    def delete_other_dims(self, keep_dim: int) -> int:
        with self.db.lock:
            cur = self.db.conn.execute("DELETE FROM semantic_vectors WHERE dim != ?", (int(keep_dim),))
            self.db.conn.commit()
            return cur.rowcount

    def recent_user_feedback(self, limit: int = 12) -> list[dict[str, Any]]:
        with self.db.lock:
            rows = self.db.conn.execute(
                """
                SELECT id, ts, text, domain_or_app, label, weight, origin
                FROM semantic_vectors
                WHERE origin = 'user'
                ORDER BY id DESC
                LIMIT ?
                """,
                (max(1, min(limit, 100)),),
            ).fetchall()
            return [dict(r) for r in rows]

    def get_meta(self, key: str, default: str = "") -> str:
        with self.db.lock:
            row = self.db.conn.execute("SELECT value FROM model_meta WHERE key = ?", (key,)).fetchone()
            return str(row["value"]) if row else default

    def set_meta(self, key: str, value: str) -> None:
        with self.db.lock:
            self.db.conn.execute(
                """
                INSERT INTO model_meta (key, value) VALUES (?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value
                """,
                (key, value),
            )
            self.db.conn.commit()

    def clear_all(self) -> int:
        with self.db.lock:
            cur = self.db.conn.execute("DELETE FROM semantic_vectors")
            self.db.conn.execute("DELETE FROM model_meta")
            self.db.conn.commit()
            return cur.rowcount


class SqliteRuleStoreRepo:
    """Repository for dynamic rules with revision tracking for EffectivePolicyStore cache."""

    def __init__(self, db: SqliteDatabase) -> None:
        self.db = db
        self.revision: int = 0

    @staticmethod
    def _row_to_rule(row: sqlite3.Row) -> RuleEntry:
        return RuleEntry(
            id=int(row["id"]),
            kind=str(row["kind"]),  # type: ignore[arg-type]
            value=str(row["value"]),
            origin=str(row["origin"]),
            confidence=float(row["confidence"]),
            reason=str(row["reason"]),
            enabled=bool(row["enabled"]),
            created_at=float(row["created_at"]),
        )

    @staticmethod
    def _row_to_pending(row: sqlite3.Row) -> PendingReviewItem:
        keys = row.keys()
        return PendingReviewItem(
            id=int(row["id"]),
            content_hash=str(row["content_hash"]),
            source=str(row["source"]),
            app_or_domain=str(row["app_or_domain"]),
            url=str(row["url"]),
            title=str(row["title"]),
            snippet=str(row["snippet"]),
            noise_score=float(row["noise_score"]),
            confidence=float(row["confidence"]),
            status=str(row["status"]),
            hit_count=int(row["hit_count"]) if "hit_count" in keys and row["hit_count"] is not None else 1,
            last_seen_at=float(row["last_seen_at"]) if "last_seen_at" in keys and row["last_seen_at"] else float(row["created_at"]),
            created_at=float(row["created_at"]),
        )

    @staticmethod
    def _row_to_proposal(row: sqlite3.Row) -> RuleProposal:
        return RuleProposal(
            id=int(row["id"]),
            pending_id=int(row["pending_id"]) if row["pending_id"] is not None else None,
            action=str(row["action"]),
            rule_kind=str(row["rule_kind"]),  # type: ignore[arg-type]
            rule_value=str(row["rule_value"]),
            confidence=float(row["confidence"]),
            reason=str(row["reason"]),
            status=str(row["status"]),
            applied_rule_id=int(row["applied_rule_id"]) if row["applied_rule_id"] is not None else None,
            created_at=float(row["created_at"]),
        )

    def list_rules(self, *, enabled_only: bool = False) -> list[RuleEntry]:
        with self.db.lock:
            sql = (
                "SELECT * FROM rules WHERE enabled = 1 ORDER BY id DESC"
                if enabled_only
                else "SELECT * FROM rules ORDER BY id DESC"
            )
            rows = self.db.conn.execute(sql).fetchall()
            return [self._row_to_rule(r) for r in rows]

    def add_rule(
        self,
        *,
        kind: RuleKind,
        value: str,
        origin: str,
        confidence: float,
        reason: str,
    ) -> RuleEntry:
        clean_val = (value or "").strip()
        now = time.time()
        with self.db.lock:
            self.db.conn.execute(
                """
                INSERT INTO rules (kind, value, origin, confidence, reason, enabled, created_at)
                VALUES (?, ?, ?, ?, ?, 1, ?)
                ON CONFLICT(kind, value) DO UPDATE SET
                    origin=excluded.origin,
                    confidence=excluded.confidence,
                    reason=excluded.reason,
                    enabled=1
                """,
                (kind, clean_val, origin[:40], float(confidence), reason[:240], now),
            )
            row = self.db.conn.execute(
                "SELECT * FROM rules WHERE kind = ? AND value = ?",
                (kind, clean_val),
            ).fetchone()
            self.db.conn.commit()
            self.revision += 1
            assert row is not None
            return self._row_to_rule(row)

    def delete_rule(self, rule_id: int) -> bool:
        with self.db.lock:
            cur = self.db.conn.execute("DELETE FROM rules WHERE id = ?", (int(rule_id),))
            self.db.conn.commit()
            if cur.rowcount > 0:
                self.revision += 1
                return True
            return False

    def set_rule_enabled(self, rule_id: int, enabled: bool) -> bool:
        with self.db.lock:
            cur = self.db.conn.execute(
                "UPDATE rules SET enabled = ? WHERE id = ?",
                (1 if enabled else 0, int(rule_id)),
            )
            self.db.conn.commit()
            if cur.rowcount > 0:
                self.revision += 1
                return True
            return False

    def clear_all(self) -> int:
        with self.db.lock:
            cur = self.db.conn.execute("DELETE FROM rules")
            self.db.conn.execute("DELETE FROM pending_review")
            self.db.conn.execute("DELETE FROM rule_proposals")
            self.db.conn.commit()
            self.revision += 1
            return cur.rowcount

    def enqueue_pending(
        self,
        *,
        content_hash: str,
        source: str,
        app_or_domain: str,
        url: str,
        title: str,
        snippet: str,
        noise_score: float,
        confidence: float,
    ) -> PendingReviewItem:
        now = time.time()
        clean_hash = content_hash[:64]
        with self.db.lock:
            self.db.conn.execute(
                """
                INSERT INTO pending_review
                    (content_hash, source, app_or_domain, url, title, snippet, noise_score, confidence, status, hit_count, last_seen_at, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', 1, ?, ?)
                ON CONFLICT(content_hash) DO UPDATE SET
                    hit_count = pending_review.hit_count + 1,
                    last_seen_at = excluded.last_seen_at,
                    status = CASE WHEN pending_review.status = 'dismissed' THEN 'dismissed' ELSE 'pending' END
                """,
                (
                    clean_hash,
                    source[:32],
                    app_or_domain[:160],
                    url[:500],
                    title[:300],
                    snippet[:300],
                    float(noise_score),
                    float(confidence),
                    now,
                    now,
                ),
            )
            row = self.db.conn.execute(
                "SELECT * FROM pending_review WHERE content_hash = ?",
                (clean_hash,),
            ).fetchone()
            self.db.conn.commit()
            assert row is not None
            return self._row_to_pending(row)

    def list_pending(self, *, status: str = "pending", limit: int = 50) -> list[PendingReviewItem]:
        with self.db.lock:
            rows = self.db.conn.execute(
                "SELECT * FROM pending_review WHERE status = ? ORDER BY hit_count DESC, id ASC LIMIT ?",
                (status, max(1, min(limit, 500))),
            ).fetchall()
            return [self._row_to_pending(r) for r in rows]

    def mark_pending(self, pending_id: int, status: str) -> bool:
        with self.db.lock:
            cur = self.db.conn.execute(
                "UPDATE pending_review SET status = ? WHERE id = ?",
                (status, int(pending_id)),
            )
            self.db.conn.commit()
            return cur.rowcount > 0

    def add_proposal(
        self,
        *,
        pending_id: int | None,
        action: str,
        rule_kind: RuleKind,
        rule_value: str,
        confidence: float,
        reason: str,
        status: str = "pending",
        applied_rule_id: int | None = None,
    ) -> RuleProposal:
        now = time.time()
        with self.db.lock:
            cur = self.db.conn.execute(
                """
                INSERT INTO rule_proposals
                    (pending_id, action, rule_kind, rule_value, confidence, reason, status, applied_rule_id, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    pending_id,
                    action[:32],
                    rule_kind,
                    rule_value[:300],
                    float(confidence),
                    reason[:240],
                    status[:24],
                    applied_rule_id,
                    now,
                ),
            )
            row = self.db.conn.execute(
                "SELECT * FROM rule_proposals WHERE id = ?",
                (int(cur.lastrowid),),
            ).fetchone()
            self.db.conn.commit()
            assert row is not None
            return self._row_to_proposal(row)

    def list_proposals(self, *, status: str | None = None, limit: int = 50) -> list[RuleProposal]:
        with self.db.lock:
            lim = max(1, min(limit, 200))
            if status:
                rows = self.db.conn.execute(
                    "SELECT * FROM rule_proposals WHERE status = ? ORDER BY id DESC LIMIT ?",
                    (status, lim),
                ).fetchall()
            else:
                rows = self.db.conn.execute(
                    "SELECT * FROM rule_proposals ORDER BY id DESC LIMIT ?",
                    (lim,),
                ).fetchall()
            return [self._row_to_proposal(r) for r in rows]

    def get_proposal(self, proposal_id: int) -> RuleProposal | None:
        with self.db.lock:
            row = self.db.conn.execute(
                "SELECT * FROM rule_proposals WHERE id = ?",
                (int(proposal_id),),
            ).fetchone()
            return self._row_to_proposal(row) if row else None

    def update_proposal_status(
        self,
        proposal_id: int,
        status: str,
        *,
        applied_rule_id: int | None = None,
    ) -> bool:
        with self.db.lock:
            cur = self.db.conn.execute(
                "UPDATE rule_proposals SET status = ?, applied_rule_id = COALESCE(?, applied_rule_id) WHERE id = ?",
                (status, applied_rule_id, int(proposal_id)),
            )
            self.db.conn.commit()
            return cur.rowcount > 0

    def add_chat_message(
        self,
        role: str,
        content: str,
        tool_calls: list[dict[str, Any]] | None = None,
    ) -> AgentChatMessage:
        now = time.time()
        tc = list(tool_calls or [])
        with self.db.lock:
            cur = self.db.conn.execute(
                "INSERT INTO agent_messages (role, content, tool_calls_json, ts) VALUES (?, ?, ?, ?)",
                (role[:16], content, json.dumps(tc, ensure_ascii=False), now),
            )
            self.db.conn.commit()
            return AgentChatMessage(id=int(cur.lastrowid), role=role, content=content, tool_calls=tc, ts=now)

    def list_chat_messages(self, limit: int = 60) -> list[AgentChatMessage]:
        with self.db.lock:
            rows = self.db.conn.execute(
                "SELECT * FROM agent_messages ORDER BY id DESC LIMIT ?",
                (max(1, min(limit, 200)),),
            ).fetchall()
            out: list[AgentChatMessage] = []
            for row in reversed(rows):
                try:
                    tcalls = json.loads(row["tool_calls_json"] or "[]")
                except Exception:
                    tcalls = []
                out.append(
                    AgentChatMessage(
                        id=int(row["id"]),
                        role=str(row["role"]),
                        content=str(row["content"]),
                        tool_calls=tcalls if isinstance(tcalls, list) else [],
                        ts=float(row["ts"]),
                    )
                )
            return out


class SqliteNotificationDigestRepo:
    def __init__(self, db: SqliteDatabase, *, max_rows: int = 1000) -> None:
        self.db = db
        self.max_rows = max_rows

    def add_entry(
        self,
        *,
        native_id: int,
        app_id: str,
        app_name: str,
        title: str,
        body: str,
        verdict: str,
        action: str,
        reason: str,
        dismissed: bool,
    ) -> NotificationDigestEntry:
        now = time.time()
        with self.db.lock:
            cur = self.db.conn.execute(
                """
                INSERT INTO notifications_digest
                    (native_id, app_id, app_name, title, body, verdict, action, reason, dismissed, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    int(native_id),
                    app_id[:160],
                    app_name[:120],
                    title[:240],
                    body[:500],
                    verdict[:16],
                    action[:32],
                    reason[:240],
                    1 if dismissed else 0,
                    now,
                ),
            )
            self.db.conn.commit()
            return NotificationDigestEntry(
                id=int(cur.lastrowid),
                native_id=int(native_id),
                app_id=app_id,
                app_name=app_name,
                title=title,
                body=body,
                verdict=verdict,  # type: ignore[arg-type]
                action=action,  # type: ignore[arg-type]
                reason=reason,
                dismissed=bool(dismissed),
                created_at=now,
            )

    def list_entries(self, limit: int = 50) -> list[NotificationDigestEntry]:
        with self.db.lock:
            rows = self.db.conn.execute(
                "SELECT * FROM notifications_digest ORDER BY id DESC LIMIT ?",
                (max(1, min(limit, 200)),),
            ).fetchall()
            return [
                NotificationDigestEntry(
                    id=int(r["id"]),
                    native_id=int(r["native_id"]),
                    app_id=str(r["app_id"]),
                    app_name=str(r["app_name"]),
                    title=str(r["title"]),
                    body=str(r["body"]),
                    verdict=str(r["verdict"]),  # type: ignore[arg-type]
                    action=str(r["action"]),  # type: ignore[arg-type]
                    reason=str(r["reason"]),
                    dismissed=bool(r["dismissed"]),
                    created_at=float(r["created_at"]),
                )
                for r in rows
            ]

    def clear(self) -> int:
        with self.db.lock:
            cur = self.db.conn.execute("DELETE FROM notifications_digest")
            self.db.conn.commit()
            return cur.rowcount


class SqliteHygieneBackupRepo:
    """Stores original pre-tweak HKCU snapshots; never overwrites an existing original backup."""

    def __init__(self, db: SqliteDatabase) -> None:
        self.db = db

    def load_all(self) -> dict[str, RegistrySnapshot]:
        with self.db.lock:
            rows = self.db.conn.execute("SELECT * FROM hygiene_backups").fetchall()
            out: dict[str, RegistrySnapshot] = {}
            for r in rows:
                try:
                    val = json.loads(r["value_json"])
                except Exception:
                    val = None
                out[str(r["tweak_id"])] = RegistrySnapshot(
                    existed=bool(r["existed"]),
                    value_type=str(r["value_type"]),
                    value=val,
                )
            return out

    def save_original_if_absent(self, tweak_id: str, snapshot: RegistrySnapshot) -> bool:
        with self.db.lock:
            cur = self.db.conn.execute(
                """
                INSERT INTO hygiene_backups (tweak_id, existed, value_type, value_json, saved_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(tweak_id) DO NOTHING
                """,
                (
                    tweak_id,
                    1 if snapshot.existed else 0,
                    snapshot.value_type,
                    json.dumps(snapshot.value, ensure_ascii=False),
                    time.time(),
                ),
            )
            self.db.conn.commit()
            return cur.rowcount > 0

    def get(self, tweak_id: str) -> RegistrySnapshot | None:
        with self.db.lock:
            r = self.db.conn.execute(
                "SELECT * FROM hygiene_backups WHERE tweak_id = ?",
                (tweak_id,),
            ).fetchone()
            if not r:
                return None
            return RegistrySnapshot(
                existed=bool(r["existed"]),
                value_type=str(r["value_type"]),
                value=json.loads(r["value_json"]),
            )

    def remove(self, tweak_id: str) -> bool:
        with self.db.lock:
            cur = self.db.conn.execute("DELETE FROM hygiene_backups WHERE tweak_id = ?", (tweak_id,))
            self.db.conn.commit()
            return cur.rowcount > 0


class SqliteBudgetLedgerRepo:
    """Stores persistent daily token, vision-crop, blocked-call, and USD cost counters per model."""

    def __init__(self, db: SqliteDatabase) -> None:
        self.db = db

    def get_day_usage(self, day_utc: str) -> list[BudgetUsageRow]:
        with self.db.lock:
            rows = self.db.conn.execute(
                "SELECT * FROM daily_budget_usage WHERE day_utc = ? ORDER BY estimated_usd DESC, model ASC",
                (day_utc[:16],),
            ).fetchall()
            return [
                BudgetUsageRow(
                    day_utc=str(r["day_utc"]),
                    provider=str(r["provider"]),
                    model=str(r["model"]),
                    input_tokens=int(r["input_tokens"]),
                    output_tokens=int(r["output_tokens"]),
                    thinking_tokens=int(r["thinking_tokens"]),
                    vision_crops=int(r["vision_crops"]),
                    calls_count=int(r["calls_count"]),
                    blocked_calls=int(r["blocked_calls"]),
                    estimated_usd=float(r["estimated_usd"]),
                    updated_at=float(r["updated_at"]),
                )
                for r in rows
            ]

    def record_usage(
        self,
        *,
        day_utc: str,
        provider: str,
        model: str,
        input_tokens: int,
        output_tokens: int,
        thinking_tokens: int,
        vision_crops: int,
        estimated_usd: float,
    ) -> None:
        now = time.time()
        with self.db.lock:
            self.db.conn.execute(
                """
                INSERT INTO daily_budget_usage
                    (day_utc, provider, model, input_tokens, output_tokens, thinking_tokens, vision_crops, calls_count, blocked_calls, estimated_usd, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, 1, 0, ?, ?)
                ON CONFLICT(day_utc, provider, model) DO UPDATE SET
                    input_tokens = daily_budget_usage.input_tokens + excluded.input_tokens,
                    output_tokens = daily_budget_usage.output_tokens + excluded.output_tokens,
                    thinking_tokens = daily_budget_usage.thinking_tokens + excluded.thinking_tokens,
                    vision_crops = daily_budget_usage.vision_crops + excluded.vision_crops,
                    calls_count = daily_budget_usage.calls_count + 1,
                    estimated_usd = daily_budget_usage.estimated_usd + excluded.estimated_usd,
                    updated_at = excluded.updated_at
                """,
                (
                    day_utc[:16],
                    provider[:32],
                    model[:80],
                    max(0, int(input_tokens)),
                    max(0, int(output_tokens)),
                    max(0, int(thinking_tokens)),
                    max(0, int(vision_crops)),
                    max(0.0, float(estimated_usd)),
                    now,
                ),
            )
            self.db.conn.commit()

    def record_blocked_call(self, *, day_utc: str, provider: str, model: str) -> None:
        now = time.time()
        with self.db.lock:
            self.db.conn.execute(
                """
                INSERT INTO daily_budget_usage
                    (day_utc, provider, model, input_tokens, output_tokens, thinking_tokens, vision_crops, calls_count, blocked_calls, estimated_usd, updated_at)
                VALUES (?, ?, ?, 0, 0, 0, 0, 0, 1, 0.0, ?)
                ON CONFLICT(day_utc, provider, model) DO UPDATE SET
                    blocked_calls = daily_budget_usage.blocked_calls + 1,
                    updated_at = excluded.updated_at
                """,
                (day_utc[:16], provider[:32], model[:80], now),
            )
            self.db.conn.commit()


class SqliteInspectionStoreRepo:
    """Stores visual regions picked by the native Windows inspector for AI analysis."""

    _MAX_CROP_B64_CHARS = 512 * 1024

    def __init__(self, db: SqliteDatabase) -> None:
        self.db = db

    @staticmethod
    def _row_to_sample(row: sqlite3.Row) -> InspectionSample:
        return InspectionSample(
            id=int(row["id"]),
            process_name=str(row["process_name"]),
            window_title=str(row["window_title"]),
            hwnd=int(row["hwnd"]),
            rx=float(row["rx"]),
            ry=float(row["ry"]),
            rw=float(row["rw"]),
            rh=float(row["rh"]),
            pixel_x=int(row["pixel_x"]),
            pixel_y=int(row["pixel_y"]),
            pixel_w=int(row["pixel_w"]),
            pixel_h=int(row["pixel_h"]),
            uia_name=str(row["uia_name"]),
            uia_control_type=str(row["uia_control_type"]),
            uia_automation_id=str(row["uia_automation_id"]),
            note=str(row["note"]),
            crop_b64=str(row["crop_b64"]),
            status=str(row["status"]),
            created_at=float(row["created_at"]),
        )

    def add_sample(
        self,
        *,
        process_name: str,
        window_title: str,
        hwnd: int,
        rx: float,
        ry: float,
        rw: float,
        rh: float,
        pixel_x: int,
        pixel_y: int,
        pixel_w: int,
        pixel_h: int,
        uia_name: str = "",
        uia_control_type: str = "",
        uia_automation_id: str = "",
        note: str = "",
        crop_b64: str = "",
    ) -> InspectionSample:
        now = time.time()
        safe_crop = (crop_b64 or "")[: self._MAX_CROP_B64_CHARS]
        with self.db.lock:
            cur = self.db.conn.execute(
                """
                INSERT INTO inspection_samples (
                    process_name, window_title, hwnd, rx, ry, rw, rh,
                    pixel_x, pixel_y, pixel_w, pixel_h,
                    uia_name, uia_control_type, uia_automation_id,
                    note, crop_b64, status, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'new', ?)
                """,
                (
                    (process_name or "")[:120],
                    (window_title or "")[:300],
                    int(hwnd),
                    max(0.0, min(1.0, float(rx))),
                    max(0.0, min(1.0, float(ry))),
                    max(0.01, min(1.0, float(rw))),
                    max(0.01, min(1.0, float(rh))),
                    int(pixel_x),
                    int(pixel_y),
                    max(1, int(pixel_w)),
                    max(1, int(pixel_h)),
                    (uia_name or "")[:240],
                    (uia_control_type or "")[:80],
                    (uia_automation_id or "")[:160],
                    (note or "")[:300],
                    safe_crop,
                    now,
                ),
            )
            sample_id = int(cur.lastrowid or 0)
            row = self.db.conn.execute(
                "SELECT * FROM inspection_samples WHERE id = ?",
                (sample_id,),
            ).fetchone()
            self.db.conn.commit()
            assert row is not None
            return self._row_to_sample(row)

    def list_samples(self, *, status: str | None = None, limit: int = 50) -> list[InspectionSample]:
        with self.db.lock:
            if status:
                rows = self.db.conn.execute(
                    "SELECT * FROM inspection_samples WHERE status = ? ORDER BY id DESC LIMIT ?",
                    (status, int(limit)),
                ).fetchall()
            else:
                rows = self.db.conn.execute(
                    "SELECT * FROM inspection_samples ORDER BY id DESC LIMIT ?",
                    (int(limit),),
                ).fetchall()
            return [self._row_to_sample(r) for r in rows]

    def get_sample(self, sample_id: int) -> InspectionSample | None:
        with self.db.lock:
            row = self.db.conn.execute(
                "SELECT * FROM inspection_samples WHERE id = ?",
                (int(sample_id),),
            ).fetchone()
            return self._row_to_sample(row) if row else None

    def update_sample_note(self, sample_id: int, note: str) -> bool:
        with self.db.lock:
            cur = self.db.conn.execute(
                "UPDATE inspection_samples SET note = ? WHERE id = ?",
                ((note or "")[:300], int(sample_id)),
            )
            self.db.conn.commit()
            return cur.rowcount > 0

    def mark_samples_status(self, sample_ids: list[int], status: str) -> int:
        ids = [int(x) for x in sample_ids if x is not None]
        if not ids:
            return 0
        placeholders = ",".join("?" for _ in ids)
        with self.db.lock:
            cur = self.db.conn.execute(
                f"UPDATE inspection_samples SET status = ? WHERE id IN ({placeholders})",
                [status[:32], *ids],
            )
            self.db.conn.commit()
            return cur.rowcount

    def delete_sample(self, sample_id: int) -> bool:
        with self.db.lock:
            cur = self.db.conn.execute(
                "DELETE FROM inspection_samples WHERE id = ?",
                (int(sample_id),),
            )
            self.db.conn.commit()
            return cur.rowcount > 0

    def clear_samples(self) -> int:
        with self.db.lock:
            cur = self.db.conn.execute("DELETE FROM inspection_samples")
            self.db.conn.commit()
            return cur.rowcount
