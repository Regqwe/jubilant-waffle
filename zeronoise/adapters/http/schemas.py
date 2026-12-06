"""HTTP Pydantic DTO schemas mapped strictly at the API boundary."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

from zeronoise.core.domain.models import BBox, Decision, Observation, OverlaySpec, RuleKind


class BBoxDTO(BaseModel):
    x: int
    y: int
    w: int
    h: int


class ObservationDTO(BaseModel):
    id: str
    source: Literal["dom", "uia", "ocr", "vision", "dns", "proxy", "mitm", "window", "notification", "sandbox"] = "dom"
    app_or_domain: str = ""
    url: str = ""
    title: str = ""
    snippet: str = ""
    bbox: BBoxDTO | None = None
    hwnd: int = 0
    image_b64: str | None = None

    def to_domain(self) -> Observation:
        box = BBox(x=self.bbox.x, y=self.bbox.y, w=self.bbox.w, h=self.bbox.h) if self.bbox else None
        return Observation(
            id=self.id,
            source=self.source,
            app_or_domain=self.app_or_domain,
            url=self.url,
            title=self.title,
            snippet=self.snippet,
            bbox=box,
            hwnd=self.hwnd,
            image_b64=self.image_b64,
        )


class DecisionDTO(BaseModel):
    id: str
    verdict: Literal["ALLOW", "BLOCK"]
    action: Literal["ALLOW", "DOM_HIDE", "NET_BLOCK", "OVERLAY_MASK", "WINDOW_MINIMIZE", "TOAST_DISMISS"]
    noise_score: float
    confidence: float
    category: str
    reason: str
    layer: str
    cache_hit: bool = False
    overlay_id: str | None = None
    deferred: bool = False

    @classmethod
    def from_domain(cls, d: Decision) -> DecisionDTO:
        return cls(
            id=d.id,
            verdict=d.verdict,
            action=d.action,
            noise_score=d.noise_score,
            confidence=d.confidence,
            category=d.category,
            reason=d.reason,
            layer=d.layer,
            cache_hit=d.cache_hit,
            overlay_id=d.overlay_id,
            deferred=d.deferred,
        )


class ClassifyRequestDTO(BaseModel):
    items: list[ObservationDTO] = Field(default_factory=list)
    fast_only: bool = False
    force_cloud: bool = False


class ClassifyResponseDTO(BaseModel):
    results: list[DecisionDTO]


class FeedbackRequestDTO(BaseModel):
    text: str
    domain: str = ""
    app: str = ""
    desired_action: Literal["BLOCK", "ALLOW"] = "BLOCK"


class EngineKeyRequestDTO(BaseModel):
    provider: Literal["google", "openai_compat"] = "google"
    api_key: str = ""


class EngineKeyTestDTO(BaseModel):
    provider: Literal["google", "openai_compat"] = "google"
    api_key: str = ""


class ThresholdsPatchDTO(BaseModel):
    semantic_cache: float | None = None
    semantic_block: float | None = None
    semantic_allow: float | None = None
    semantic_min_confidence: float | None = None
    distill_min_confidence: float | None = None
    cache_ttl_sec: int | None = None


class DomainsPatchDTO(BaseModel):
    hard_block_domains: list[str] | None = None
    blocked_domains: list[str] | None = None
    allowed_domains: list[str] | None = None
    blocked_url_patterns: list[str] | None = None
    blocked_keywords: list[str] | None = None


class EngineProfilePatchDTO(BaseModel):
    decision_model: str | None = None
    text_model: str | None = None
    vision_model: str | None = None
    embed_model: str | None = None
    embed_dim: int | None = None
    thinking_level: Literal["MINIMAL", "LOW", "MEDIUM", "HIGH"] | None = None
    thinking_budget: int | None = None
    max_concurrency: int | None = None


class PolicyPatchDTO(BaseModel):
    mode: Literal["focus", "balanced", "paused"] | None = None
    censorship_mode: Literal["off", "soft_blur", "strict_hide", "focus_full"] | None = None
    blocked_categories: list[str] | None = None
    allowed_topics: list[str] | None = None
    custom_prompt: str | None = None
    active_engine: Literal["google", "openai_compat"] | None = None
    thresholds: ThresholdsPatchDTO | None = None
    domains: DomainsPatchDTO | None = None
    engines: dict[str, EngineProfilePatchDTO] | None = None


class OverlayObjectCreateDTO(BaseModel):
    id: str | None = None
    kind: Literal["mask", "card", "badge", "rect", "hud"] = "card"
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

    def to_domain(self) -> OverlaySpec:
        return OverlaySpec(
            id=self.id,
            kind=self.kind,
            target_hwnd=self.target_hwnd,
            x=self.x,
            y=self.y,
            w=self.w,
            h=self.h,
            title=self.title,
            body=self.body,
            color=self.color,
            accent=self.accent,
            opacity=self.opacity,
            click_through=self.click_through,
            ttl_sec=self.ttl_sec,
        )


class WorkerRegisterDTO(BaseModel):
    worker_id: str
    role: str = "worker"
    pid: int = 0
    metrics: dict[str, Any] = Field(default_factory=dict)
    last_error: str = ""


class ActiveWindowDTO(BaseModel):
    hwnd: int
    pid: int = 0
    process_name: str = ""
    title: str = ""
    bbox: BBoxDTO | None = None


class RuleCreateDTO(BaseModel):
    kind: RuleKind
    value: str
    reason: str = ""
    origin: str = "user"
    confidence: float = 1.0


class RuleToggleDTO(BaseModel):
    enabled: bool


class AgentConfigPatchDTO(BaseModel):
    mode: Literal["sleep", "assist", "active"] | None = None
    heartbeat_interval_sec: int | None = None
    auto_apply_min_confidence: float | None = None
    max_pending_batch: int | None = None
    frame_visible: bool | None = None
    drawer_open: bool | None = None
    computer_use_enabled: bool | None = None
    shell_theme: Literal["newyear_glass", "minimal_glass", "off"] | None = None
    pet_visible: bool | None = None
    pet_dock_y_ratio: float | None = None
    pet_collapsed: bool | None = None


class AgentChatRequestDTO(BaseModel):
    message: str


class AgentMemoryUpdateDTO(BaseModel):
    content: str


class WindowsConfigPatchDTO(BaseModel):
    uia_allowed_processes: list[str] | None = None
    uia_scan_interval_ms: int | None = None
    dhash_hamming_threshold: int | None = None
    event_debounce_ms: int | None = None
    ocr_enabled: bool | None = None
    vision_fallback_enabled: bool | None = None
    notifications_mode: Literal["off", "reactive", "quiet_gateway"] | None = None
    notifications_critical_apps: list[str] | None = None
    overlay_hotkey: str | None = None
    mask_opacity: float | None = Field(default=None, ge=0.0, le=1.0)
    mask_darkness: float | None = Field(default=None, ge=0.0, le=1.0)
    mask_image_enabled: bool | None = None
    mask_image_name: str | None = None


class MaskImageUploadDTO(BaseModel):
    image_b64: str
    filename: str = "frame.png"


class BudgetConfigPatchDTO(BaseModel):
    daily_budget_usd: float | None = None
    max_vision_crops_per_day: int | None = None
    min_live_dom_batch_size: int | None = None
    min_heartbeat_batch_size: int | None = None
    heartbeat_max_wait_sec: int | None = None
    max_heartbeat_context_tokens: int | None = None
    cloud_embeddings_on_live_path: bool | None = None
    force_heartbeat_thinking_level: Literal["MINIMAL", "LOW", "MEDIUM", "HIGH"] | None = None


class FalsePositiveRunDTO(BaseModel):
    limit: int = 150
    min_risk: float = 0.25
    include_resolved: bool = False
    use_ai: bool = False


class FalsePositiveResolveDTO(BaseModel):
    event_id: int
    resolution: Literal["whitelist_domain", "disable_rule", "confirm_block"]
    rule_id: int | None = None
    extra_event_ids: list[int] = Field(default_factory=list)


class HygieneActionDTO(BaseModel):
    tweak_ids: list[str] | None = None
    risk_level: Literal["safe", "moderate"] | None = None


class NotificationIngestDTO(BaseModel):
    native_id: int
    app_id: str = ""
    app_name: str = ""
    title: str = ""
    body: str = ""


class RuntimePatchDTO(BaseModel):
    openai_base_url: str | None = None
    allowed_extension_ids: list[str] | None = None


class InspectionSampleCreateDTO(BaseModel):
    process_name: str
    window_title: str = ""
    hwnd: int = 0
    rx: float = 0.0
    ry: float = 0.0
    rw: float = 0.25
    rh: float = 0.25
    pixel_x: int = 0
    pixel_y: int = 0
    pixel_w: int = 100
    pixel_h: int = 100
    uia_name: str = ""
    uia_control_type: str = ""
    uia_automation_id: str = ""
    note: str = ""
    crop_b64: str = ""


class InspectionSampleNoteDTO(BaseModel):
    note: str = ""


class InspectorAnalyzeDTO(BaseModel):
    sample_ids: list[int] | None = None
    user_goal: str = ""
    auto_apply: bool = False


class GoalSynthesizeDTO(BaseModel):
    goal: str
    auto_apply: bool = False
    update_policy_topics: bool = False


class BlockingGenerateDTO(BaseModel):
    description: str = ""
    auto_apply: bool = True
    use_picked_samples: bool = True
    abstract_enabled: bool = True
    sample_scopes: dict[int, Literal["messages", "region"]] = Field(default_factory=dict)


class BlockingPreviewDTO(BaseModel):
    description: str = ""
    use_picked_samples: bool = True
    abstract_enabled: bool = True
    sample_scopes: dict[int, Literal["messages", "region"]] = Field(default_factory=dict)


class BlockingApplyPlanDTO(BaseModel):
    rules: list[dict[str, Any]] = Field(default_factory=list)
    description: str = ""
    abstract_enabled: bool = True
    blocked_categories: list[str] = Field(default_factory=list)
    allowed_topics: list[str] = Field(default_factory=list)
    mark_sample_ids: list[int] = Field(default_factory=list)


class AbstractTestDTO(BaseModel):
    text: str
    app_or_domain: str = ""
    description: str = ""
