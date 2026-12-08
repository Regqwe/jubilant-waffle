"""Pure domain models: observations, decisions, URL canonicalization, action routing, and overlay scene objects."""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import re
import time
from typing import Any, Iterable, Literal
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse


Verdict = Literal["ALLOW", "BLOCK"]
ActionType = Literal["ALLOW", "DOM_HIDE", "NET_BLOCK", "OVERLAY_MASK", "WINDOW_MINIMIZE", "TOAST_DISMISS"]
ObservationSource = Literal["dom", "uia", "ocr", "vision", "dns", "proxy", "mitm", "window", "notification", "sandbox"]
OverlayKind = Literal["mask", "card", "badge", "rect", "hud"]
RuleKind = Literal[
    "hard_block_domain",
    "blocked_domain",
    "allowed_domain",
    "allowed_url_pattern",
    "allowed_app",
    "blocked_url_pattern",
    "blocked_keyword",
    "blocked_app",
    "blocked_title_regex",
    "blocked_channel",
    "blocked_window_region",
]
VALID_RULE_KINDS: frozenset[str] = frozenset(
    {
        "hard_block_domain",
        "blocked_domain",
        "allowed_domain",
        "allowed_url_pattern",
        "allowed_app",
        "blocked_url_pattern",
        "blocked_keyword",
        "blocked_app",
        "blocked_title_regex",
        "blocked_channel",
        "blocked_window_region",
    }
)


def merge_unique(base: Iterable[str], extra: Iterable[str]) -> list[str]:
    """Appends non-empty strings from extra to base using case-insensitive deduplication."""
    out = list(base)
    seen = {str(x or "").strip().lower() for x in out if str(x or "").strip()}
    for item in extra:
        clean = str(item or "").strip()
        if clean and clean.lower() not in seen:
            seen.add(clean.lower())
            out.append(clean)
    return out

TRACKING_QUERY_PARAMS = frozenset(
    {
        "fbclid",
        "gclid",
        "dclid",
        "yclid",
        "ymclid",
        "mc_cid",
        "mc_eid",
        "si",
        "pp",
        "feature",
        "ab_channel",
    }
)


@dataclass(frozen=True)
class BBox:
    x: int
    y: int
    w: int
    h: int


@dataclass(frozen=True)
class Observation:
    id: str
    source: ObservationSource = "dom"
    app_or_domain: str = ""
    url: str = ""
    title: str = ""
    snippet: str = ""
    bbox: BBox | None = None
    hwnd: int = 0
    image_b64: str | None = None


@dataclass(frozen=True)
class Decision:
    id: str
    verdict: Verdict
    action: ActionType
    noise_score: float
    confidence: float
    category: str
    reason: str
    layer: str
    cache_hit: bool = False
    overlay_id: str | None = None
    deferred: bool = False


def normalize_domain(value: str) -> str:
    raw = (value or "").strip().lower()
    if not raw:
        return ""
    if "://" in raw:
        parsed = urlparse(raw)
        raw = parsed.hostname or ""
    else:
        raw = raw.split("/")[0].split(":")[0]
    if raw.startswith("www."):
        raw = raw[4:]
    return raw


def canonicalize_url(url: str) -> str:
    """Normalizes scheme/host, drops fragments and tracking params, sorts query params."""
    raw = (url or "").strip()
    if not raw:
        return ""
    if "://" not in raw:
        return raw.lower()
    try:
        parsed = urlparse(raw)
    except Exception:
        return raw.lower()
    scheme = (parsed.scheme or "https").lower()
    hostname = (parsed.hostname or "").lower()
    if hostname.startswith("www."):
        hostname = hostname[4:]
    port = parsed.port
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc = f"{hostname}:{port}"
    else:
        netloc = hostname
    path = parsed.path or "/"
    filtered_q = [
        (k, v)
        for k, v in parse_qsl(parsed.query, keep_blank_values=True)
        if not k.lower().startswith("utm_") and k.lower() not in TRACKING_QUERY_PARAMS
    ]
    filtered_q.sort()
    query = urlencode(filtered_q, doseq=True)
    return urlunparse((scheme, netloc, path, "", query, ""))


def route_action(*, verdict: str, source: str, has_bbox: bool) -> ActionType:
    """Maps ALLOW/BLOCK verdict and source into an execution action."""
    if verdict != "BLOCK":
        return "ALLOW"
    src = (source or "").lower()
    if src == "dom":
        return "DOM_HIDE"
    if src in {"uia", "ocr", "vision"}:
        return "OVERLAY_MASK" if has_bbox else "ALLOW"
    if src in {"dns", "proxy", "mitm", "network"}:
        return "NET_BLOCK"
    if src == "window":
        return "WINDOW_MINIMIZE"
    if src == "notification":
        return "TOAST_DISMISS"
    return "OVERLAY_MASK" if has_bbox else "DOM_HIDE"


def hash_observation(mode: str, obs: Observation) -> str:
    """Canonical observation hash including normalized domain, canonical URL, text, and image digest."""
    canon_url = canonicalize_url(obs.url)
    dom = normalize_domain(obs.app_or_domain) or (obs.app_or_domain or "").strip().lower()
    img_sig = hashlib.sha256(obs.image_b64.encode("ascii")).hexdigest()[:16] if obs.image_b64 else ""
    cache_bucket = "web" if obs.source in {"dom", "mitm"} else obs.source
    raw = (
        f"{mode}|{cache_bucket}|{dom}|{canon_url}|"
        f"{obs.title.strip().lower()}|{obs.snippet[:200].strip().lower()}|{img_sig}"
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class OverlaySpec:
    kind: OverlayKind = "card"
    target_hwnd: int = 0
    x: int = 40
    y: int = 40
    w: int = 320
    h: int = 96
    title: str = "Объект ZeroNoise"
    body: str = ""
    color: str = "#0f172a"
    accent: str = "#38bdf8"
    opacity: float = 0.94
    click_through: bool = True
    ttl_sec: float = 30.0
    id: str | None = None


@dataclass(frozen=True)
class OverlayObject:
    id: str
    kind: OverlayKind
    target_hwnd: int
    x: int
    y: int
    w: int
    h: int
    title: str
    body: str
    color: str
    accent: str
    opacity: float
    click_through: bool
    ttl_sec: float
    created_at: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "kind": self.kind,
            "target_hwnd": self.target_hwnd,
            "x": self.x,
            "y": self.y,
            "w": self.w,
            "h": self.h,
            "title": self.title,
            "body": self.body,
            "color": self.color,
            "accent": self.accent,
            "opacity": self.opacity,
            "click_through": self.click_through,
            "ttl_sec": self.ttl_sec,
            "created_at": self.created_at,
        }


@dataclass(frozen=True)
class SceneSnapshot:
    revision: int
    count: int
    objects: list[OverlayObject]

    def to_dict(self) -> dict:
        return {
            "revision": self.revision,
            "count": self.count,
            "objects": [obj.to_dict() for obj in self.objects],
        }


@dataclass(frozen=True)
class WorkerInfo:
    worker_id: str
    role: str
    status: str  # "online" | "stale" | "offline"
    pid: int = 0
    last_seen: float = field(default_factory=time.time)
    metrics: dict[str, Any] = field(default_factory=dict)
    last_error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "worker_id": self.worker_id,
            "role": self.role,
            "status": self.status,
            "pid": int(self.pid),
            "last_seen": float(self.last_seen),
            "metrics": dict(self.metrics),
            "last_error": self.last_error,
        }


@dataclass(frozen=True)
class ActiveWindowContext:
    hwnd: int
    pid: int
    process_name: str
    title: str
    bbox: BBox | None = None
    updated_at: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return {
            "hwnd": int(self.hwnd),
            "pid": int(self.pid),
            "process_name": self.process_name,
            "title": self.title,
            "bbox": {"x": self.bbox.x, "y": self.bbox.y, "w": self.bbox.w, "h": self.bbox.h}
            if self.bbox is not None
            else None,
            "updated_at": float(self.updated_at),
        }


@dataclass(frozen=True)
class HubEvent:
    type: str
    topic: str
    source: str
    ts: float = field(default_factory=time.time)
    payload: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": self.type,
            "topic": self.topic,
            "source": self.source,
            "ts": float(self.ts),
            "payload": dict(self.payload),
        }


@dataclass(frozen=True)
class RuleEntry:
    id: int
    kind: RuleKind
    value: str
    origin: str  # "user" | "mcp" | "agent_auto" | "feedback"
    confidence: float
    reason: str
    enabled: bool = True
    created_at: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": int(self.id),
            "kind": self.kind,
            "value": self.value,
            "origin": self.origin,
            "confidence": float(self.confidence),
            "reason": self.reason,
            "enabled": bool(self.enabled),
            "created_at": float(self.created_at),
        }


@dataclass(frozen=True)
class PendingReviewItem:
    id: int
    content_hash: str
    source: str
    app_or_domain: str
    url: str
    title: str
    snippet: str
    noise_score: float
    confidence: float
    status: str  # "pending" | "resolved" | "dismissed"
    hit_count: int = 1
    last_seen_at: float = field(default_factory=time.time)
    created_at: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": int(self.id),
            "content_hash": self.content_hash,
            "source": self.source,
            "app_or_domain": self.app_or_domain,
            "url": self.url,
            "title": self.title,
            "snippet": self.snippet,
            "noise_score": float(self.noise_score),
            "confidence": float(self.confidence),
            "status": self.status,
            "hit_count": int(self.hit_count),
            "last_seen_at": float(self.last_seen_at),
            "created_at": float(self.created_at),
        }


@dataclass(frozen=True)
class RuleProposal:
    id: int
    pending_id: int | None
    action: str  # "allow_exception" | "block_rule"
    rule_kind: RuleKind
    rule_value: str
    confidence: float
    reason: str
    status: str  # "pending" | "applied" | "rejected" | "undone"
    applied_rule_id: int | None = None
    created_at: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": int(self.id),
            "pending_id": self.pending_id,
            "action": self.action,
            "rule_kind": self.rule_kind,
            "rule_value": self.rule_value,
            "confidence": float(self.confidence),
            "reason": self.reason,
            "status": self.status,
            "applied_rule_id": self.applied_rule_id,
            "created_at": float(self.created_at),
        }


@dataclass(frozen=True)
class ToastNotification:
    native_id: int
    app_id: str
    app_name: str
    title: str
    body: str = ""
    received_at: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return {
            "native_id": int(self.native_id),
            "app_id": self.app_id,
            "app_name": self.app_name,
            "title": self.title,
            "body": self.body,
            "received_at": float(self.received_at),
        }


@dataclass(frozen=True)
class NotificationDigestEntry:
    id: int
    native_id: int
    app_id: str
    app_name: str
    title: str
    body: str
    verdict: Verdict
    action: ActionType
    reason: str
    dismissed: bool
    created_at: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": int(self.id),
            "native_id": int(self.native_id),
            "app_id": self.app_id,
            "app_name": self.app_name,
            "title": self.title,
            "body": self.body,
            "verdict": self.verdict,
            "action": self.action,
            "reason": self.reason,
            "dismissed": bool(self.dismissed),
            "created_at": float(self.created_at),
        }


@dataclass(frozen=True)
class RegistryTweakSpec:
    id: str
    category: str
    risk_level: Literal["safe", "moderate"]
    subkey: str
    value_name: str
    value_type: Literal["REG_DWORD", "REG_SZ"]
    desired_value: int | str
    description: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "category": self.category,
            "risk_level": self.risk_level,
            "subkey": self.subkey,
            "value_name": self.value_name,
            "value_type": self.value_type,
            "desired_value": self.desired_value,
            "description": self.description,
        }


@dataclass(frozen=True)
class RegistrySnapshot:
    existed: bool
    value_type: str = ""
    value: int | str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "existed": bool(self.existed),
            "value_type": self.value_type,
            "value": self.value,
        }


@dataclass(frozen=True)
class TweakAuditItem:
    spec: RegistryTweakSpec
    current: RegistrySnapshot
    is_applied: bool
    has_backup: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            **self.spec.to_dict(),
            "current": self.current.to_dict(),
            "is_applied": bool(self.is_applied),
            "has_backup": bool(self.has_backup),
        }


@dataclass(frozen=True)
class AgentChatMessage:
    id: int
    role: str  # "user" | "assistant" | "system"
    content: str
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    ts: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": int(self.id),
            "role": self.role,
            "content": self.content,
            "tool_calls": list(self.tool_calls),
            "ts": float(self.ts),
        }


@dataclass(frozen=True)
class BudgetUsageRow:
    day_utc: str
    provider: str
    model: str
    input_tokens: int = 0
    output_tokens: int = 0
    thinking_tokens: int = 0
    vision_crops: int = 0
    calls_count: int = 0
    blocked_calls: int = 0
    estimated_usd: float = 0.0
    updated_at: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return {
            "day_utc": self.day_utc,
            "provider": self.provider,
            "model": self.model,
            "input_tokens": int(self.input_tokens),
            "output_tokens": int(self.output_tokens),
            "thinking_tokens": int(self.thinking_tokens),
            "vision_crops": int(self.vision_crops),
            "calls_count": int(self.calls_count),
            "blocked_calls": int(self.blocked_calls),
            "estimated_usd": round(float(self.estimated_usd), 8),
            "updated_at": float(self.updated_at),
        }


@dataclass(frozen=True)
class BudgetSnapshot:
    day_utc: str
    spent_usd: float
    daily_budget_usd: float
    remaining_usd: float
    utilization_pct: float
    vision_crops_used: int
    max_vision_crops_per_day: int
    local_only_active: bool
    total_input_tokens: int
    total_output_tokens: int
    total_thinking_tokens: int
    blocked_calls: int
    by_model: list[BudgetUsageRow] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "day_utc": self.day_utc,
            "spent_usd": round(float(self.spent_usd), 6),
            "daily_budget_usd": round(float(self.daily_budget_usd), 6),
            "remaining_usd": round(float(self.remaining_usd), 6),
            "utilization_pct": round(float(self.utilization_pct), 2),
            "vision_crops_used": int(self.vision_crops_used),
            "max_vision_crops_per_day": int(self.max_vision_crops_per_day),
            "local_only_active": bool(self.local_only_active),
            "total_input_tokens": int(self.total_input_tokens),
            "total_output_tokens": int(self.total_output_tokens),
            "total_thinking_tokens": int(self.total_thinking_tokens),
            "blocked_calls": int(self.blocked_calls),
            "by_model": [r.to_dict() for r in self.by_model],
        }


@dataclass(frozen=True)
class FalsePositiveCandidate:
    event_id: int
    ts: float
    source: str
    app_or_domain: str
    url: str
    title: str
    action: str
    category: str
    reason: str
    engine_layer: str
    noise_score: float
    confidence: float
    fp_risk_score: float
    signals: list[str]
    suggested_action: str
    matched_rule_id: int | None = None
    audit_status: str = ""
    ai_fp_probability: float | None = None
    ai_confidence: float | None = None
    ai_fix: str = ""
    occurrences: int = 1
    similar_event_ids: list[int] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "event_id": int(self.event_id),
            "ts": float(self.ts),
            "source": self.source,
            "app_or_domain": self.app_or_domain,
            "url": self.url,
            "title": self.title,
            "action": self.action,
            "category": self.category,
            "reason": self.reason,
            "engine_layer": self.engine_layer,
            "noise_score": round(float(self.noise_score), 3),
            "confidence": round(float(self.confidence), 3),
            "fp_risk_score": round(float(self.fp_risk_score), 3),
            "signals": list(self.signals),
            "suggested_action": self.suggested_action,
            "matched_rule_id": self.matched_rule_id,
            "audit_status": self.audit_status,
            "ai_fp_probability": round(float(self.ai_fp_probability), 3)
            if self.ai_fp_probability is not None
            else None,
            "ai_confidence": round(float(self.ai_confidence), 3)
            if self.ai_confidence is not None
            else None,
            "ai_fix": self.ai_fix,
            "occurrences": int(self.occurrences),
            "similar_event_ids": [int(x) for x in self.similar_event_ids],
        }


def parse_window_region_rule(raw: str) -> dict[str, Any] | None:
    """Parses and clamps a blocked_window_region JSON specification."""
    if not raw or not isinstance(raw, str):
        return None
    try:
        data = json.loads(raw)
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    process = str(data.get("process") or data.get("process_name") or "").strip().lower()
    if not process:
        return None
    bbox_src = (
        data["normalized_bbox"]
        if isinstance(data.get("normalized_bbox"), dict)
        else (data["bbox"] if isinstance(data.get("bbox"), dict) else None)
    )
    try:
        rx_v = data["rx"] if "rx" in data else (bbox_src["rx"] if bbox_src and "rx" in bbox_src else None)
        ry_v = data["ry"] if "ry" in data else (bbox_src["ry"] if bbox_src and "ry" in bbox_src else None)
        rw_v = data["rw"] if "rw" in data else (bbox_src["rw"] if bbox_src and "rw" in bbox_src else None)
        rh_v = data["rh"] if "rh" in data else (bbox_src["rh"] if bbox_src and "rh" in bbox_src else None)
        if rx_v is None or ry_v is None or rw_v is None or rh_v is None:
            return None
        rx = float(rx_v)
        ry = float(ry_v)
        rw = float(rw_v)
        rh = float(rh_v)
    except (KeyError, TypeError, ValueError):
        return None
    rx = max(0.0, min(0.98, rx))
    ry = max(0.0, min(0.98, ry))
    rw = max(0.02, min(1.0 - rx, rw))
    rh = max(0.02, min(1.0 - ry, rh))
    title_contains = str(data.get("title_contains") or "").strip().lower()
    label = str(data.get("label") or "").strip()

    raw_scope = str(data.get("scope") or "region").strip().lower()
    scope = "messages" if raw_scope == "messages" else "region"

    raw_kw = data.get("keywords")
    if isinstance(raw_kw, str):
        raw_kw = [part.strip() for part in re.split(r"[,;\n]+", raw_kw) if part.strip()]
    keywords: list[str] = []
    if isinstance(raw_kw, list):
        seen_kw: set[str] = set()
        for item in raw_kw:
            tok = str(item or "").strip().lower()
            if tok and len(tok) <= 64 and tok not in seen_kw:
                seen_kw.add(tok)
                keywords.append(tok)
                if len(keywords) >= 25:
                    break

    abstract_prompt = str(data.get("abstract_prompt") or "").strip()[:320]

    opacity: float | None = None
    if data.get("opacity") is not None:
        try:
            op_f = float(data["opacity"])
            opacity = round(max(0.15, min(0.92, op_f)), 3)
        except (TypeError, ValueError):
            opacity = None

    out: dict[str, Any] = {
        "process": process[:120],
        "title_contains": title_contains[:120],
        "rx": round(rx, 4),
        "ry": round(ry, 4),
        "rw": round(rw, 4),
        "rh": round(rh, 4),
        "label": label[:80],
    }
    if scope != "region" or keywords or abstract_prompt or opacity is not None:
        out["scope"] = scope
        if keywords:
            out["keywords"] = keywords
        if abstract_prompt:
            out["abstract_prompt"] = abstract_prompt
        if opacity is not None:
            out["opacity"] = opacity
    return out


def format_window_region_rule(
    *,
    process: str,
    rx: float,
    ry: float,
    rw: float,
    rh: float,
    title_contains: str = "",
    label: str = "",
    scope: str = "region",
    keywords: list[str] | None = None,
    abstract_prompt: str = "",
    opacity: float | None = None,
) -> str:
    """Formats a normalized blocked_window_region rule as compact canonical JSON."""
    payload: dict[str, Any] = {
        "process": process,
        "title_contains": title_contains,
        "rx": rx,
        "ry": ry,
        "rw": rw,
        "rh": rh,
        "label": label,
    }
    if scope and str(scope).strip().lower() != "region":
        payload["scope"] = str(scope).strip().lower()
    if keywords:
        payload["keywords"] = list(keywords)
    if abstract_prompt and abstract_prompt.strip():
        payload["abstract_prompt"] = abstract_prompt.strip()
    if opacity is not None:
        payload["opacity"] = opacity
    parsed = parse_window_region_rule(json.dumps(payload, ensure_ascii=False))
    if parsed is None:
        raise ValueError("Invalid blocked_window_region specification: process is required")
    return json.dumps(parsed, ensure_ascii=False, separators=(",", ":"))


def extract_enabled_window_region_rules(rules: Iterable[RuleEntry]) -> list[dict[str, Any]]:
    """Filters enabled blocked_window_region entries and parses their normalized JSON payloads."""
    out: list[dict[str, Any]] = []
    for rule in rules:
        if not rule.enabled or rule.kind != "blocked_window_region":
            continue
        parsed = parse_window_region_rule(rule.value)
        if parsed is not None:
            out.append({"id": int(rule.id), "rule": parsed, "reason": rule.reason})
    return out


def describe_rule_human(kind: str, value: str, reason: str = "") -> dict[str, Any]:
    """Produces a plain-Russian readable summary and scope tag for any RuleKind."""
    k = (kind or "").strip()
    val = (value or "").strip()
    clean_reason = (reason or "").strip()

    if k == "blocked_window_region":
        parsed = parse_window_region_rule(val)
        if parsed is None:
            return {
                "title": f"Область окна: {val[:60]}",
                "detail": clean_reason or "Правило экранной области",
                "badge": "Область",
                "scope": "region",
            }
        proc = parsed["process"]
        title_sub = parsed.get("title_contains") or ""
        lbl = parsed.get("label") or ""
        scope = str(parsed.get("scope") or "region")
        kws = list(parsed.get("keywords") or [])
        abs_p = str(parsed.get("abstract_prompt") or "").strip()
        target_name = f"{proc}" + (f" ({title_sub})" if title_sub else "")
        pct_w = int(round(float(parsed["rw"]) * 100))
        pct_h = int(round(float(parsed["rh"]) * 100))

        if scope == "messages":
            criteria: list[str] = []
            if kws:
                criteria.append(f"слова: {', '.join(kws[:6])}" + ("..." if len(kws) > 6 else ""))
            if abs_p:
                criteria.append(f"смысл ИИ: «{abs_p[:90]}»")
            crit_txt = "; ".join(criteria) if criteria else (clean_reason or "активный фильтр политики/ИИ")
            return {
                "title": f"Сообщения в {target_name}: {lbl or 'лента'}",
                "detail": f"Скрываются только подходящие сообщения ({crit_txt}); сам гаджет остаётся доступен.",
                "badge": "Сообщения",
                "scope": "messages",
            }

        return {
            "title": f"Скрытие блока в {target_name}: {lbl or f'{pct_w}%×{pct_h}%'}",
            "detail": clean_reason or f"Полупрозрачная маска на статичную область ({pct_w}%×{pct_h}% окна).",
            "badge": "Блок",
            "scope": "region",
        }

    if k == "hard_block_domain":
        return {
            "title": f"Жёсткий блок домена {val}",
            "detail": clean_reason or "Трекер или рекламный домен полностью блокируется в сети.",
            "badge": "Трекер",
            "scope": "domain",
        }
    if k == "blocked_domain":
        return {
            "title": f"Блокировка сайта {val}",
            "detail": clean_reason or "Домен блокируется браузерным перехватчиком и нативными сенсорами.",
            "badge": "Сайт",
            "scope": "domain",
        }
    if k == "allowed_domain":
        return {
            "title": f"Исключение сайта: {val}",
            "detail": clean_reason or "Полное исключение сайта: прокси, DOM-инъекция, экранные маски и ИИ-проверка отключены.",
            "badge": "Исключение (сайт)",
            "scope": "allow",
        }
    if k == "allowed_url_pattern":
        return {
            "title": f"Исключение ссылки: {val}",
            "detail": clean_reason or "Полное исключение URL/пути: страница и карточки на ней не фильтруются.",
            "badge": "Исключение (URL)",
            "scope": "allow",
        }
    if k == "allowed_app":
        return {
            "title": f"Исключение приложения: {val}",
            "detail": clean_reason or "Полное исключение приложения: UIA-сканирование, маски и ИИ-проверка отключены.",
            "badge": "Исключение (приложение)",
            "scope": "allow",
        }
    if k == "blocked_url_pattern":
        return {
            "title": f"Блок URL с «{val}»",
            "detail": clean_reason or "Запросы и страницы, содержащие этот фрагмент пути, отсекаются сразу (0 токенов).",
            "badge": "URL",
            "scope": "url",
        }
    if k == "blocked_keyword":
        return {
            "title": f"Блок по слову/фразе «{val}»",
            "detail": clean_reason or "Скрываются карточки и сообщения с этим триггером.",
            "badge": "Слово",
            "scope": "keyword",
        }
    if k == "blocked_app":
        return {
            "title": f"Блокировка приложения {val}",
            "detail": clean_reason or "Окно этого приложения перекрывается маской, когда оно на переднем плане.",
            "badge": "Приложение",
            "scope": "app",
        }
    if k == "blocked_title_regex":
        return {
            "title": f"Блок окна/вкладки по заголовку «{val}»",
            "detail": clean_reason or "Скрываются окна и вкладки, чей заголовок совпадает с регулярным выражением.",
            "badge": "Заголовок",
            "scope": "title",
        }
    if k == "blocked_channel":
        return {
            "title": f"Блокировка канала/автора «{val}»",
            "detail": clean_reason or "Скрываются сообщения, карточки и окна этого канала или автора.",
            "badge": "Канал",
            "scope": "channel",
        }
    return {
        "title": f"{k}: {val[:60]}",
        "detail": clean_reason,
        "badge": k,
        "scope": k,
    }


@dataclass(frozen=True)
class InspectionSample:
    id: int
    process_name: str
    window_title: str
    hwnd: int
    rx: float
    ry: float
    rw: float
    rh: float
    pixel_x: int
    pixel_y: int
    pixel_w: int
    pixel_h: int
    uia_name: str = ""
    uia_control_type: str = ""
    uia_automation_id: str = ""
    note: str = ""
    crop_b64: str = ""
    status: str = "new"
    created_at: float = field(default_factory=time.time)

    def to_dict(self, *, include_crop: bool = True) -> dict[str, Any]:
        return {
            "id": int(self.id),
            "process_name": self.process_name,
            "window_title": self.window_title,
            "hwnd": int(self.hwnd),
            "rx": round(float(self.rx), 4),
            "ry": round(float(self.ry), 4),
            "rw": round(float(self.rw), 4),
            "rh": round(float(self.rh), 4),
            "pixel_x": int(self.pixel_x),
            "pixel_y": int(self.pixel_y),
            "pixel_w": int(self.pixel_w),
            "pixel_h": int(self.pixel_h),
            "uia_name": self.uia_name,
            "uia_control_type": self.uia_control_type,
            "uia_automation_id": self.uia_automation_id,
            "note": self.note,
            "crop_b64": self.crop_b64 if include_crop else "",
            "status": self.status,
            "created_at": float(self.created_at),
        }
