"""Port protocols isolating core domain and application logic from concrete adapters."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Mapping, Protocol, runtime_checkable

from zeronoise.core.domain.models import (
    ActiveWindowContext,
    AgentChatMessage,
    BudgetSnapshot,
    BudgetUsageRow,
    HubEvent,
    InspectionSample,
    NotificationDigestEntry,
    Observation,
    OverlayObject,
    OverlaySpec,
    PendingReviewItem,
    RegistrySnapshot,
    RuleEntry,
    RuleKind,
    RuleProposal,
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
        WindowsConfig,
    )


@dataclass(frozen=True)
class AiJudgment:
    id: str
    verdict: str  # "ALLOW" | "BLOCK"
    noise_score: float
    confidence: float
    category: str
    reason: str
    route: str = "cache_only"


class EmbeddingEngine(Protocol):
    provider_id: str

    async def embed_batch(
        self,
        texts: list[str],
        *,
        model: str,
        dim: int,
        task_type: str = "CLASSIFICATION",
    ) -> list[list[float]] | None: ...


class ClassifierEngine(Protocol):
    provider_id: str

    async def classify_batch(
        self,
        items: list[Observation],
        *,
        policy: PolicyConfig,
        profile: EngineProfile,
        recent_examples: list[dict[str, Any]],
    ) -> dict[str, AiJudgment]: ...


class AiEngine(EmbeddingEngine, ClassifierEngine, Protocol):
    def is_configured(self) -> bool: ...

    def telemetry_snapshot(self) -> dict[str, Any]: ...


class EngineRegistryPort(Protocol):
    def get(self, provider_id: str) -> AiEngine: ...

    def list_providers(self) -> list[dict[str, Any]]: ...


class PolicyStorePort(Protocol):
    def get_policy(self) -> PolicyConfig: ...

    def update_policy(self, patch: dict[str, Any]) -> PolicyConfig: ...


class DecisionCachePort(Protocol):
    def get(self, content_hash: str) -> dict[str, Any] | None: ...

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

    def delete(self, vector_id: int) -> bool: ...

    def delete_by_origin(self, origin: str) -> int: ...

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
    ) -> PendingReviewItem: ...

    def list_pending(self, *, status: str = "pending", limit: int = 50) -> list[PendingReviewItem]: ...

    def mark_pending(self, pending_id: int, status: str) -> bool: ...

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
    ) -> RuleProposal: ...

    def list_proposals(self, *, status: str | None = None, limit: int = 50) -> list[RuleProposal]: ...

    def get_proposal(self, proposal_id: int) -> RuleProposal | None: ...

    def update_proposal_status(
        self,
        proposal_id: int,
        status: str,
        *,
        applied_rule_id: int | None = None,
    ) -> bool: ...

    def add_chat_message(
        self,
        role: str,
        content: str,
        tool_calls: list[dict[str, Any]] | None = None,
    ) -> AgentChatMessage: ...

    def list_chat_messages(self, limit: int = 60) -> list[AgentChatMessage]: ...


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


class AgentMemoryPort(Protocol):
    def ensure_initialized(self) -> None: ...

    def list_files(self) -> list[str]: ...

    def read_file(self, name: str) -> str: ...

    def write_file(self, name: str, content: str) -> None: ...

    def append_daily_log(self, line: str) -> None: ...

    def build_system_context(self, max_tokens: int = 2000) -> str: ...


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


class ToolChatEngine(Protocol):
    provider_id: str

    def is_configured(self) -> bool: ...

    async def chat_with_tools(
        self,
        messages: list[dict[str, Any]],
        *,
        system_instruction: str,
        tools: list[dict[str, Any]],
        profile: EngineProfile,
        thinking_level_override: str | None = None,
    ) -> dict[str, Any]: ...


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
