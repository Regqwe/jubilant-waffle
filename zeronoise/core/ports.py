"""Port protocols isolating core domain and application logic from concrete adapters."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal, Mapping, Protocol, runtime_checkable

from zeronoise.core.domain.models import (
    ActiveWindowContext,
    BBox,
    BudgetSnapshot,
    BudgetUsageRow,
    HubEvent,
    InspectionSample,
    NotificationDigestEntry,
    Observation,
    OverlayObject,
    OverlaySpec,
    RegistrySnapshot,
    RuleEntry,
    RuleKind,
    SceneSnapshot,
    ToastNotification,
    WorkerInfo,
)

if TYPE_CHECKING:
    from zeronoise.config import (
        AgentConfig,
        BudgetConfig,
        EngineProfile,
        NetworkConfig,
        PolicyConfig,
        RuntimeConfig,
        TimerConfig,
        WindowsConfig,
    )


ModelKind = Literal["llm", "embedding", "ocr", "decision"]


class PromptRegistryPort(Protocol):
    def get(self, section: str, key: str, default: str = "") -> str: ...

    def render(self, section: str, key: str, **kwargs: Any) -> str: ...

    def reload(self) -> None: ...


@dataclass(frozen=True)
class LLMMessage:
    role: Literal["user", "assistant"] = "user"
    text: str = ""
    # Tuple of (mime_type, base64_data), e.g. ("image/png", "...")
    images: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class LLMRequest:
    messages: list[LLMMessage]
    system_instruction: str = ""
    model: str = ""
    temperature: float = 0.1
    json_mode: bool = False
    response_schema: dict[str, Any] | None = None
    thinking_level: str | None = None
    thinking_budget: int | None = None


@dataclass(frozen=True)
class LLMResponse:
    text: str
    model: str
    provider: str
    input_tokens: int = 0
    output_tokens: int = 0
    thinking_tokens: int = 0
    cached_tokens: int = 0
    latency_ms: float = 0.0


@dataclass(frozen=True)
class EmbeddingResponse:
    vectors: list[list[float]]
    dim: int
    model: str
    provider: str
    input_tokens: int = 0
    latency_ms: float = 0.0


@dataclass(frozen=True)
class OCRBlock:
    text: str
    bbox: BBox | None = None
    confidence: float = 1.0


@dataclass(frozen=True)
class OCRResponse:
    text: str
    blocks: list[OCRBlock] = field(default_factory=list)
    model: str = ""
    provider: str = ""
    latency_ms: float = 0.0


@dataclass(frozen=True)
class AiJudgment:
    id: str
    verdict: str  # "ALLOW" | "BLOCK"
    noise_score: float
    confidence: float
    category: str
    reason: str


@dataclass(frozen=True)
class DecisionRequest:
    items: list[Observation]
    policy: PolicyConfig
    profile: EngineProfile
    model: str = ""
    recent_feedback: list[dict[str, Any]] = field(default_factory=list)
    ocr_texts: dict[str, str] = field(default_factory=dict)
    is_vision: bool = False


@dataclass(frozen=True)
class DecisionResponse:
    judgments: dict[str, AiJudgment]
    provider: str
    model: str = ""
    latency_ms: float = 0.0
    error: str = ""


class BaseModelPort(Protocol):
    provider_id: str
    model_kind: ModelKind

    def is_configured(self) -> bool: ...

    def telemetry_snapshot(self) -> dict[str, Any]: ...

    async def aclose(self) -> None: ...


class LLMModelPort(BaseModelPort, Protocol):
    async def generate(self, req: LLMRequest) -> LLMResponse: ...

    async def verify_key(self, api_key: str, *, profile: EngineProfile) -> dict[str, Any]: ...


class EmbeddingModelPort(BaseModelPort, Protocol):
    is_local: bool
    default_dim: int

    async def embed_batch(
        self,
        texts: list[str],
        *,
        model: str,
        dim: int,
        task_type: str = "CLASSIFICATION",
    ) -> EmbeddingResponse | None: ...


class OCRModelPort(BaseModelPort, Protocol):
    is_local: bool

    async def extract_text(
        self,
        image_b64: str,
        *,
        mime_type: str = "",
        model: str = "",
        prompt_hint: str = "",
    ) -> OCRResponse: ...


class DecisionModelPort(BaseModelPort, Protocol):
    async def classify(self, req: DecisionRequest) -> DecisionResponse: ...


class ModelRouterPort(Protocol):
    def active_provider(self) -> str: ...

    def get_llm(self, provider: str | None = None) -> LLMModelPort: ...

    def get_embedding(self, provider: str | None = None) -> EmbeddingModelPort: ...

    def get_ocr(self, provider: str | None = None) -> OCRModelPort: ...

    def get_decision(self, provider: str | None = None) -> DecisionModelPort: ...

    def ocr_is_local(self, provider: str | None = None) -> bool: ...

    def embedding_is_local(self, provider: str | None = None) -> bool: ...

    def effective_embed_dim(self, fallback_dim: int, provider: str | None = None) -> int: ...

    def is_configured(self, kind: ModelKind = "llm", provider: str | None = None) -> bool: ...

    async def generate(
        self,
        req: LLMRequest,
        *,
        provider: str | None = None,
        allow_fallback: bool = True,
    ) -> LLMResponse: ...

    async def embed_batch(
        self,
        texts: list[str],
        *,
        model: str,
        dim: int,
        task_type: str = "CLASSIFICATION",
        provider: str | None = None,
    ) -> EmbeddingResponse | None: ...

    async def extract_ocr(
        self,
        image_b64: str,
        *,
        mime_type: str = "",
        model: str = "",
        prompt_hint: str = "",
        provider: str | None = None,
    ) -> OCRResponse: ...

    async def classify(
        self,
        req: DecisionRequest,
        *,
        provider: str | None = None,
    ) -> DecisionResponse: ...

    async def verify_provider_key(
        self,
        provider: str,
        api_key: str,
        *,
        profile: EngineProfile,
    ) -> dict[str, Any]: ...

    def set_openai_base_url(self, base_url: str) -> None: ...

    def list_models(self) -> list[dict[str, Any]]: ...

    async def aclose(self) -> None: ...


class PolicyStorePort(Protocol):
    def get_policy(self) -> PolicyConfig: ...

    def update_policy(self, patch: dict[str, Any]) -> PolicyConfig: ...

    def invalidate_cache(self) -> None: ...


class DecisionCachePort(Protocol):
    def get(self, content_hash: str) -> dict[str, Any] | None: ...

    def get_many(self, content_hashes: list[str]) -> dict[str, dict[str, Any]]: ...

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
    ) -> None: ...

    def put_many(self, rows: list[dict[str, Any]]) -> None: ...

    def clear(self) -> int: ...


class EventLogPort(Protocol):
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
    ) -> None: ...

    def log_many(self, rows: list[dict[str, Any]]) -> None: ...

    def recent(self, limit: int = 50) -> list[dict[str, Any]]: ...

    def stats(self) -> dict[str, Any]: ...

    def list_blocks(self, *, limit: int = 150, include_resolved: bool = False) -> list[dict[str, Any]]: ...

    def get_event(self, event_id: int) -> dict[str, Any] | None: ...

    def set_audit_status(self, event_id: int, status: str) -> bool: ...

    def domain_allow_counts(self, limit: int = 500) -> dict[str, int]: ...

    def layer_funnel_stats(self) -> dict[str, Any]: ...


class VectorStorePort(Protocol):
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
    ) -> int: ...

    def list_by_dim(self, dim: int) -> list[dict[str, Any]]: ...

    def list_user_entries_other_dim(self, dim: int, *, limit: int = 500) -> list[dict[str, Any]]: ...

    def delete(self, vector_id: int) -> bool: ...

    def delete_by_origin(self, origin: str) -> int: ...

    def delete_other_dims(self, keep_dim: int) -> int: ...

    def recent_user_feedback(self, limit: int = 12) -> list[dict[str, Any]]: ...

    def get_meta(self, key: str, default: str = "") -> str: ...

    def set_meta(self, key: str, value: str) -> None: ...


class SecretBackendPort(Protocol):
    backend_name: str

    def read(self, name: str) -> str | None: ...

    def write(self, name: str, value: str) -> None: ...

    def delete(self, name: str) -> None: ...


class SecretManagerPort(Protocol):
    @property
    def backend_name(self) -> str: ...

    def get_engine_key(self, provider_id: str) -> str: ...

    def set_engine_key(self, provider_id: str, key: str) -> None: ...

    def masked_engine_key(self, provider_id: str) -> str: ...

    def has_engine_key(self, provider_id: str) -> bool: ...

    def get_or_create_api_token(self) -> str: ...


class SceneHubPort(Protocol):
    def upsert(self, spec: OverlaySpec) -> OverlayObject: ...

    def remove(self, obj_id: str) -> bool: ...

    def remove_by_hwnd(self, target_hwnd: int) -> int: ...

    def clear(self) -> int: ...

    def snapshot(self) -> SceneSnapshot: ...


@runtime_checkable
class NetworkFlowPort(Protocol):
    """Framework-agnostic abstraction of an intercepted HTTP/HTTPS transaction."""

    @property
    def method(self) -> str: ...

    @property
    def scheme(self) -> str: ...

    @property
    def host(self) -> str: ...

    @property
    def port(self) -> int: ...

    @property
    def path(self) -> str: ...

    @property
    def url(self) -> str: ...

    @property
    def request_headers(self) -> Mapping[str, str]: ...

    @property
    def request_body(self) -> bytes: ...

    @property
    def response_status(self) -> int | None: ...

    @property
    def response_headers(self) -> Mapping[str, str]: ...

    @property
    def response_body(self) -> bytes | None: ...

    def has_response(self) -> bool: ...

    def set_response(self, status: int, body: bytes, headers: dict[str, str]) -> None: ...

    def set_response_header(self, name: str, value: str) -> None: ...

    def delete_response_header(self, name: str) -> None: ...

    def update_response_body(self, body: bytes) -> None: ...


@runtime_checkable
class CoreBridgePort(Protocol):
    """Async client protocol from network interceptor to ZeroNoise Core HTTP API."""

    async def check_domain(self, domain: str, *, source: str = "mitm") -> dict[str, Any]: ...

    async def classify(
        self,
        items: list[dict[str, Any]],
        *,
        fast_only: bool = False,
        timeout_sec: float | None = None,
    ) -> dict[str, Any]: ...

    async def send_feedback(
        self,
        *,
        text: str,
        domain: str,
        desired_action: str,
        app: str = "",
    ) -> dict[str, Any]: ...

    async def undo_feedback(self, vector_id: int) -> dict[str, Any] | None: ...

    async def get_policy_summary(self) -> dict[str, Any]: ...


@runtime_checkable
class CaManagerPort(Protocol):
    """Windows root certificate status and explicit opt-in installation port."""

    def status(self) -> dict[str, Any]: ...

    def install(self) -> dict[str, Any]: ...

    def remove(self) -> dict[str, Any]: ...


class ConfigControlPort(Protocol):
    def get_runtime(self) -> RuntimeConfig: ...

    def update_runtime(self, patch: dict[str, Any]) -> RuntimeConfig: ...

    def get_policy(self) -> PolicyConfig: ...

    def update_policy(self, patch: dict[str, Any]) -> PolicyConfig: ...

    def get_network(self) -> NetworkConfig: ...

    def update_network(self, patch: dict[str, Any]) -> NetworkConfig: ...

    def get_agent(self) -> AgentConfig: ...

    def update_agent(self, patch: dict[str, Any]) -> AgentConfig: ...

    def get_windows(self) -> WindowsConfig: ...

    def update_windows(self, patch: dict[str, Any]) -> WindowsConfig: ...

    def get_budget(self) -> BudgetConfig: ...

    def update_budget(self, patch: dict[str, Any]) -> BudgetConfig: ...

    def get_timer(self) -> TimerConfig: ...

    def update_timer(self, patch: dict[str, Any]) -> TimerConfig: ...


class DataHubPort(Protocol):
    def register_worker(
        self,
        *,
        worker_id: str,
        role: str,
        pid: int = 0,
        metrics: dict[str, Any] | None = None,
    ) -> WorkerInfo: ...

    def heartbeat_worker(
        self,
        *,
        worker_id: str,
        role: str = "",
        pid: int = 0,
        metrics: dict[str, Any] | None = None,
        last_error: str = "",
    ) -> WorkerInfo: ...

    def unregister_worker(self, worker_id: str) -> bool: ...

    def list_workers(self) -> list[WorkerInfo]: ...

    def update_active_window(self, ctx: ActiveWindowContext) -> ActiveWindowContext: ...

    def get_active_window(self) -> ActiveWindowContext | None: ...

    def publish(self, event: HubEvent) -> None: ...

    def state_snapshot(self, extra: dict[str, Any] | None = None) -> dict[str, Any]: ...

    def subscribe(self, topics: set[str] | None = None) -> Any: ...

    def unsubscribe(self, queue: Any) -> None: ...


class RuleStorePort(Protocol):
    def list_rules(self, *, enabled_only: bool = False) -> list[RuleEntry]: ...

    def add_rule(
        self,
        *,
        kind: RuleKind,
        value: str,
        origin: str,
        confidence: float,
        reason: str,
    ) -> RuleEntry: ...

    def delete_rule(self, rule_id: int) -> bool: ...

    def set_rule_enabled(self, rule_id: int, enabled: bool) -> bool: ...


class InspectionStorePort(Protocol):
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
    ) -> InspectionSample: ...

    def list_samples(self, *, status: str | None = None, limit: int = 50) -> list[InspectionSample]: ...

    def get_sample(self, sample_id: int) -> InspectionSample | None: ...

    def update_sample_note(self, sample_id: int, note: str) -> bool: ...

    def mark_samples_status(self, sample_ids: list[int], status: str) -> int: ...

    def delete_sample(self, sample_id: int) -> bool: ...

    def clear_samples(self) -> int: ...


class NotificationDigestPort(Protocol):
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
    ) -> NotificationDigestEntry: ...

    def list_entries(self, limit: int = 50) -> list[NotificationDigestEntry]: ...

    def clear(self) -> int: ...


class NotificationListenerPort(Protocol):
    def status(self) -> dict[str, Any]: ...

    def fetch_recent(self, limit: int = 20) -> list[ToastNotification]: ...

    def remove_notification(self, native_id: int) -> bool: ...


class HkcuRegistryPort(Protocol):
    def read_value(self, subkey: str, value_name: str) -> RegistrySnapshot: ...

    def write_value(self, subkey: str, value_name: str, value_type: str, value: int | str) -> None: ...

    def delete_value(self, subkey: str, value_name: str) -> bool: ...


class HygieneBackupPort(Protocol):
    def load_all(self) -> dict[str, RegistrySnapshot]: ...

    def save_original_if_absent(self, tweak_id: str, snapshot: RegistrySnapshot) -> bool: ...

    def get(self, tweak_id: str) -> RegistrySnapshot | None: ...

    def remove(self, tweak_id: str) -> bool: ...


class BudgetLedgerPort(Protocol):
    def get_day_usage(self, day_utc: str) -> list[BudgetUsageRow]: ...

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
    ) -> None: ...

    def record_blocked_call(self, *, day_utc: str, provider: str, model: str) -> None: ...


class BudgetGuardPort(Protocol):
    def can_spend(self, provider: str, model: str, *, vision_crops: int = 0) -> tuple[bool, str]: ...

    def record_usage(
        self,
        *,
        provider: str,
        model: str,
        input_tokens: int = 0,
        output_tokens: int = 0,
        thinking_tokens: int = 0,
        vision_crops: int = 0,
    ) -> BudgetSnapshot: ...

    def is_local_only(self) -> bool: ...

    def snapshot(self) -> BudgetSnapshot: ...
