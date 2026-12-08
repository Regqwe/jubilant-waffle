"""Composition root wiring configuration, YAML prompts, DPAPI secrets, SQLite, ModelRouter, PipelineOrchestrator, and services."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable

from zeronoise.adapters.dpapi_secrets import BaseSecretBackend, SecretManager, WindowsDpapiBackend
from zeronoise.adapters.models import (
    BaseDecisionModel,
    BaseEmbeddingModel,
    BaseLLMModel,
    BaseOCRModel,
    GeminiEmbeddingModel,
    GeminiLLMModel,
    LLMDecisionModel,
    LocalOnnxEmbeddingModel,
    ModelRouter,
    OpenAICompatEmbeddingModel,
    OpenAICompatLLMModel,
    VisionOCRModel,
)
from zeronoise.adapters.network.proxy import InProcessNetworkController
from zeronoise.adapters.prompts import YamlPromptStore
from zeronoise.adapters.scene_hub import CoreDataHub, InMemorySceneHub, LiveLogHub
from zeronoise.adapters.sqlite_store import (
    SqliteBudgetLedgerRepo,
    SqliteDatabase,
    SqliteDecisionCacheRepo,
    SqliteEventLogRepo,
    SqliteHygieneBackupRepo,
    SqliteInspectionStoreRepo,
    SqliteNotificationDigestRepo,
    SqliteRuleStoreRepo,
    SqliteVectorStoreRepo,
)
from zeronoise.adapters.windows.system_workers import HkcuRegistryAdapter
from zeronoise.config import ConfigManager, EnvOverrides
from zeronoise.core.application.budget import BudgetGuardService
from zeronoise.core.application.explore_agent import ExploreSessionGraph
from zeronoise.core.application.memory import FeedbackService, SemanticMemoryService
from zeronoise.core.application.orchestrator import PipelineOrchestrator
from zeronoise.core.application.stages import (
    CacheStage,
    FastRulesStage,
    LLMClassifierStage,
    OCRStage,
    SemanticMemoryStage,
)
from zeronoise.core.application.timer_service import FocusTimerService
from zeronoise.core.application.windows_services import (
    EffectivePolicyStore,
    HygieneService,
    NotificationService,
)
from zeronoise.core.domain.models import HubEvent, extract_enabled_window_region_rules
from zeronoise.core.ports import HkcuRegistryPort, NotificationListenerPort, PromptRegistryPort
from zeronoise.runtime_paths import log_file_path, resource_path


@dataclass
class AppContainer:
    config_manager: ConfigManager
    prompt_store: PromptRegistryPort
    secret_manager: SecretManager
    api_token: str
    db: SqliteDatabase
    cache_repo: SqliteDecisionCacheRepo
    event_repo: SqliteEventLogRepo
    vector_repo: SqliteVectorStoreRepo
    rule_store: SqliteRuleStoreRepo
    inspection_repo: SqliteInspectionStoreRepo
    digest_repo: SqliteNotificationDigestRepo
    hygiene_backup_repo: SqliteHygieneBackupRepo
    budget_ledger_repo: SqliteBudgetLedgerRepo
    budget_guard: BudgetGuardService
    data_hub: CoreDataHub
    log_hub: LiveLogHub
    network_controller: InProcessNetworkController
    policy_store: EffectivePolicyStore
    semantic_service: SemanticMemoryService
    model_router: ModelRouter
    scene_hub: InMemorySceneHub
    orchestrator: PipelineOrchestrator
    feedback_service: FeedbackService
    hygiene_service: HygieneService
    notification_service: NotificationService
    notification_listener: NotificationListenerPort | None
    timer_service: FocusTimerService | None = None
    local_embedder: LocalOnnxEmbeddingModel | None = None
    explore_agent: ExploreSessionGraph | None = None
    shutdown_callbacks: list[Callable[[], None]] = field(default_factory=list)
    event_loop: Any = None

    def build_state_snapshot(self) -> dict[str, Any]:
        policy = self.policy_store.get_policy()
        agent = self.config_manager.get_agent()
        windows = self.config_manager.get_windows()
        stats = self.event_repo.stats()
        funnel = self.event_repo.layer_funnel_stats()
        budget = self.budget_guard.snapshot().to_dict()
        enabled_rules = self.rule_store.list_rules(enabled_only=True)
        sem_metrics = self.semantic_service.metrics()
        return self.data_hub.state_snapshot(
            extra={
                "policy": {
                    "mode": policy.mode,
                    "censorship_mode": policy.censorship_mode,
                    "active_engine": policy.active_engine,
                    "blocked_keywords": list(policy.domains.blocked_keywords),
                    "blocked_apps": list(policy.domains.blocked_apps),
                    "blocked_title_regexes": list(policy.domains.blocked_title_regexes),
                    "blocked_channels": list(policy.domains.blocked_channels),
                    "blocked_domains": list(policy.domains.blocked_domains),
                    "hard_block_domains": list(policy.domains.hard_block_domains),
                    "allowed_domains": list(policy.domains.allowed_domains),
                    "allowed_url_patterns": list(policy.domains.allowed_url_patterns),
                    "allowed_apps": list(policy.domains.allowed_apps),
                    "blocked_url_patterns": list(policy.domains.blocked_url_patterns),
                    "blocked_categories": list(policy.blocked_categories),
                    "allowed_topics": list(policy.allowed_topics),
                    "custom_prompt": policy.custom_prompt,
                    "semantic_vectors_count": int(sem_metrics.get("total_vectors") or 0),
                },
                "agent": agent.to_dict(),
                "windows": {
                    "notifications_mode": windows.notifications_mode,
                    "uia_allowed_processes": windows.uia_allowed_processes,
                    "mask_opacity": float(windows.mask_opacity),
                    "mask_darkness": float(windows.mask_darkness),
                    "mask_image_enabled": bool(windows.mask_image_enabled),
                    "mask_image_name": windows.mask_image_name,
                },
                "stats": stats,
                "funnel": funnel,
                "budget": budget,
                "models": self.model_router.list_models(),
                "stages": self.orchestrator.stage_names(),
                "rules_count": len(enabled_rules),
                "window_region_rules": extract_enabled_window_region_rules(enabled_rules),
                "scene_count": self.scene_hub.snapshot().count,
                "timer": self.timer_service.snapshot().to_dict() if self.timer_service is not None else {},
            }
        )


def _resolve_prompts_store(cfg_mgr: ConfigManager, override: PromptRegistryPort | None) -> PromptRegistryPort:
    if override is not None:
        return override
    candidate = cfg_mgr.env.config_dir / "prompts.yaml"
    if candidate.exists():
        return YamlPromptStore(candidate)
    return YamlPromptStore(resource_path("config", "prompts.yaml"))


def build_container(
    env: EnvOverrides | None = None,
    *,
    config_manager: ConfigManager | None = None,
    prompt_store_override: PromptRegistryPort | None = None,
    model_router_override: ModelRouter | None = None,
    llm_overrides: dict[str, BaseLLMModel] | None = None,
    embedding_overrides: dict[str, BaseEmbeddingModel] | None = None,
    ocr_overrides: dict[str, BaseOCRModel] | None = None,
    decision_overrides: dict[str, BaseDecisionModel] | None = None,
    secret_backend: BaseSecretBackend | None = None,
    registry_adapter: HkcuRegistryPort | None = None,
    notification_listener: NotificationListenerPort | None = None,
) -> AppContainer:
    cfg_mgr = config_manager or ConfigManager(env)
    active_env = cfg_mgr.env
    prompt_store = _resolve_prompts_store(cfg_mgr, prompt_store_override)

    backend = secret_backend or WindowsDpapiBackend(cfg_mgr.data_dir)
    secret_manager = SecretManager(
        backend,
        env_engine_keys=active_env.effective_engine_keys(),
        env_api_token=active_env.api_token,
    )
    api_token = secret_manager.get_or_create_api_token()

    db = SqliteDatabase(cfg_mgr.db_path)
    cache_repo = SqliteDecisionCacheRepo(db)
    event_repo = SqliteEventLogRepo(db)
    vector_repo = SqliteVectorStoreRepo(db)
    rule_store = SqliteRuleStoreRepo(db)
    inspection_repo = SqliteInspectionStoreRepo(db)
    digest_repo = SqliteNotificationDigestRepo(db)
    hygiene_backup_repo = SqliteHygieneBackupRepo(db)
    budget_ledger_repo = SqliteBudgetLedgerRepo(db)

    data_hub = CoreDataHub()
    log_hub = LiveLogHub(data_hub=data_hub, file_path=log_file_path("core", cfg_mgr.data_dir))

    def _on_hub_event(ev: HubEvent) -> None:
        if ev.type == "decision.blocked":
            cnt = int(ev.payload.get("blocked_count", 0))
            if cnt > 0:
                log_hub.emit("INFO", "filter", f"Заблокировано элементов: {cnt}")
        elif ev.type == "inspector.sample_added":
            proc = ev.payload.get("process_name", "")
            label = ev.payload.get("uia_name") or ev.payload.get("window_title") or ""
            log_hub.emit("INFO", "inspector", f"Выделен блок: {proc} — {str(label)[:80]}")
        elif ev.type == "rules.updated":
            log_hub.emit("INFO", "filter", "Правила блокировки обновлены")
        elif ev.type == "budget.exhausted":
            log_hub.emit("WARN", "ai", f"Budget Guard: {ev.payload.get('reason', 'лимит исчерпан')}")

    data_hub.add_publish_observer(_on_hub_event)

    budget_guard = BudgetGuardService(
        config_control=cfg_mgr,
        ledger=budget_ledger_repo,
        data_hub=data_hub,
    )
    policy_store = EffectivePolicyStore(
        config_control=cfg_mgr,
        rule_store=rule_store,
        data_hub=data_hub,
    )
    network_controller = InProcessNetworkController(
        config_manager=cfg_mgr,
        data_hub=data_hub,
        log_hub=log_hub,
        api_token=api_token,
    )

    policy = policy_store.get_policy()
    runtime = cfg_mgr.get_runtime()
    active_profile = policy.active_profile()

    scene_hub = InMemorySceneHub(
        on_change=lambda snap: data_hub.publish(
            HubEvent(type="scene.updated", topic="scene", source="scene_hub", payload=snap.to_dict())
        )
    )

    local_embedder: LocalOnnxEmbeddingModel | None = None
    if model_router_override is not None:
        model_router = model_router_override
    else:
        google_profile = policy.engines.get("google")
        openai_profile = policy.engines.get("openai_compat")
        g_conc = google_profile.max_concurrency if google_profile else 4
        o_conc = openai_profile.max_concurrency if openai_profile else 4

        llms: dict[str, BaseLLMModel] = {
            "google": GeminiLLMModel(
                secret_manager=secret_manager,
                budget_guard=budget_guard,
                max_concurrency=g_conc,
            ),
            "openai_compat": OpenAICompatLLMModel(
                base_url=runtime.openai_base_url,
                secret_manager=secret_manager,
                budget_guard=budget_guard,
                max_concurrency=o_conc,
            ),
        }
        if llm_overrides:
            for k, m in llm_overrides.items():
                if m.budget_guard is None:
                    m.budget_guard = budget_guard
                llms[k] = m

        local_embedder = LocalOnnxEmbeddingModel(
            models_root=cfg_mgr.data_dir / "models",
            secret_manager=secret_manager,
            preset="rubert-tiny2",
            budget_guard=budget_guard,
        )
        embeddings: dict[str, BaseEmbeddingModel] = {
            "local_onnx": local_embedder,
            "google": GeminiEmbeddingModel(
                secret_manager=secret_manager,
                budget_guard=budget_guard,
                max_concurrency=g_conc,
            ),
            "openai_compat": OpenAICompatEmbeddingModel(
                base_url=runtime.openai_base_url,
                secret_manager=secret_manager,
                budget_guard=budget_guard,
                max_concurrency=o_conc,
            ),
        }
        if embedding_overrides:
            for k, m in embedding_overrides.items():
                if m.budget_guard is None:
                    m.budget_guard = budget_guard
                embeddings[k] = m

        def _active_provider() -> str:
            return policy_store.get_policy().active_engine

        def _default_vision_model() -> str:
            prof = policy_store.get_policy().active_profile()
            return prof.vision_model or prof.text_model

        ocrs: dict[str, BaseOCRModel] = {
            "vision_ocr": VisionOCRModel(
                llm_resolver=lambda: model_router.get_llm(),
                default_model_resolver=_default_vision_model,
                prompt_store=prompt_store,
                secret_manager=secret_manager,
                budget_guard=budget_guard,
            ),
        }
        if ocr_overrides:
            ocrs.update(ocr_overrides)

        decisions: dict[str, BaseDecisionModel] = {
            "llm_decision": LLMDecisionModel(
                generate_fn=lambda req: model_router.generate(req),
                llm_configured_fn=lambda: model_router.is_configured("llm"),
                active_provider_fn=_active_provider,
                prompt_store=prompt_store,
                secret_manager=secret_manager,
                budget_guard=budget_guard,
            ),
        }
        if decision_overrides:
            decisions.update(decision_overrides)

        model_router = ModelRouter(
            llms=llms,
            embeddings=embeddings,
            ocrs=ocrs,
            decisions=decisions,
            secret_manager=secret_manager,
            active_provider_fn=_active_provider,
            log_fn=log_hub.emit,
        )

    eff_dim_fn = getattr(model_router, "effective_embed_dim", None)
    initial_embed_dim = (
        int(eff_dim_fn(active_profile.embed_dim))
        if callable(eff_dim_fn)
        else int(active_profile.embed_dim)
    )
    semantic_service = SemanticMemoryService(
        vector_repo,
        dim=initial_embed_dim,
        on_change=lambda m: data_hub.publish(
            HubEvent(type="semantic.updated", topic="semantic", source="semantic_memory", payload=m)
        ),
    )

    stages = [
        CacheStage(cache_repo),
        FastRulesStage(),
        OCRStage(only_when_local=True),
        SemanticMemoryStage(semantic_service),
        LLMClassifierStage(semantic_service=semantic_service, vector_store=vector_repo),
    ]
    orchestrator = PipelineOrchestrator(
        stages=stages,
        policy_store=policy_store,
        cache=cache_repo,
        event_log=event_repo,
        model_router=model_router,
        scene_hub=scene_hub,
        data_hub=data_hub,
        budget_guard=budget_guard,
        config_control=cfg_mgr,
    )
    feedback_service = FeedbackService(
        policy_store=policy_store,
        cache=cache_repo,
        semantic_service=semantic_service,
        model_router=model_router,
    )
    explore_agent = ExploreSessionGraph(
        model_router=model_router,
        prompt_store=prompt_store,
        policy_store=policy_store,
        config_control=cfg_mgr,
        rule_store=rule_store,
        inspection_store=inspection_repo,
        event_log=event_repo,
        cache=cache_repo,
        feedback_service=feedback_service,
        semantic_service=semantic_service,
        data_hub=data_hub,
    )

    reg: HkcuRegistryPort = registry_adapter or HkcuRegistryAdapter()
    listener: NotificationListenerPort | None = notification_listener

    hygiene_service = HygieneService(
        config_control=cfg_mgr,
        registry=reg,
        backup_store=hygiene_backup_repo,
        data_hub=data_hub,
    )
    notification_service = NotificationService(
        config_control=cfg_mgr,
        orchestrator=orchestrator,
        digest_store=digest_repo,
        listener=listener,
        data_hub=data_hub,
    )

    def _on_timer_mode_switched(new_mode: str, reason: str) -> None:
        network_controller.invalidate_policy_cache()
        try:
            cache_repo.clear()
        except Exception:
            pass
        log_hub.emit("INFO", "system", f"Таймер → режим «{new_mode}»: {reason}")

    timer_service = FocusTimerService(
        config_control=cfg_mgr,
        policy_store=policy_store,
        data_hub=data_hub,
        on_mode_switched=_on_timer_mode_switched,
    )

    return AppContainer(
        config_manager=cfg_mgr,
        prompt_store=prompt_store,
        secret_manager=secret_manager,
        api_token=api_token,
        db=db,
        cache_repo=cache_repo,
        event_repo=event_repo,
        vector_repo=vector_repo,
        rule_store=rule_store,
        inspection_repo=inspection_repo,
        digest_repo=digest_repo,
        hygiene_backup_repo=hygiene_backup_repo,
        budget_ledger_repo=budget_ledger_repo,
        budget_guard=budget_guard,
        data_hub=data_hub,
        log_hub=log_hub,
        network_controller=network_controller,
        policy_store=policy_store,
        semantic_service=semantic_service,
        model_router=model_router,
        scene_hub=scene_hub,
        orchestrator=orchestrator,
        feedback_service=feedback_service,
        hygiene_service=hygiene_service,
        notification_service=notification_service,
        notification_listener=listener,
        timer_service=timer_service,
        local_embedder=local_embedder,
        explore_agent=explore_agent,
    )


def create_app(
    env: EnvOverrides | None = None,
    *,
    config_manager: ConfigManager | None = None,
    prompt_store_override: PromptRegistryPort | None = None,
    model_router_override: ModelRouter | None = None,
    llm_overrides: dict[str, BaseLLMModel] | None = None,
    embedding_overrides: dict[str, BaseEmbeddingModel] | None = None,
    ocr_overrides: dict[str, BaseOCRModel] | None = None,
    decision_overrides: dict[str, BaseDecisionModel] | None = None,
    secret_backend: BaseSecretBackend | None = None,
    registry_adapter: HkcuRegistryPort | None = None,
    notification_listener: NotificationListenerPort | None = None,
) -> Any:
    from zeronoise.adapters.http.app import build_fastapi_app

    container = build_container(
        env=env,
        config_manager=config_manager,
        prompt_store_override=prompt_store_override,
        model_router_override=model_router_override,
        llm_overrides=llm_overrides,
        embedding_overrides=embedding_overrides,
        ocr_overrides=ocr_overrides,
        decision_overrides=decision_overrides,
        secret_backend=secret_backend,
        registry_adapter=registry_adapter,
        notification_listener=notification_listener,
    )
    return build_fastapi_app(container)
