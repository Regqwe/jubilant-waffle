"""HTTP Pydantic DTO schemas mapped strictly at the API boundary."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

from zeronoise.core.domain.models import BBox, Decision, Observation, RuleKind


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
    allowed_url_patterns: list[str] | None = None
    allowed_apps: list[str] | None = None
    blocked_url_patterns: list[str] | None = None
    blocked_keywords: list[str] | None = None
    blocked_apps: list[str] | None = None
    blocked_title_regexes: list[str] | None = None
    blocked_channels: list[str] | None = None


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
    pet_widget_mode: Literal["pet", "timer"] | None = None


class TimerConfigPatchDTO(BaseModel):
    focus_minutes: int | None = Field(default=None, ge=1, le=240)
    break_minutes: int | None = Field(default=None, ge=1, le=120)
    auto_start_break: bool | None = None
    auto_start_focus: bool | None = None
    pause_filtering_on_break: bool | None = None


class TimerActionDTO(BaseModel):
    action: Literal["start_focus", "start_break", "pause", "resume", "toggle_pause", "skip", "stop"]
    minutes: int | None = Field(default=None, ge=1, le=240)


class WindowsConfigPatchDTO(BaseModel):
    uia_allowed_processes: list[str] | None = None
    uia_scan_interval_ms: int | None = None
    dhash_hamming_threshold: int | None = None
    event_debounce_ms: int | None = None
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


class AbstractTestDTO(BaseModel):
    text: str
    app_or_domain: str = ""
    description: str = ""


class ExploreChatDTO(BaseModel):
    message: str
    include_images: bool = True


class ExploreApplyDTO(BaseModel):
    action_ids: list[str] | None = None


class ExploreResetDTO(BaseModel):
    clear_samples: bool = False


class NetworkStartDTO(BaseModel):
    mode: Literal["local", "system_proxy"] | None = None
