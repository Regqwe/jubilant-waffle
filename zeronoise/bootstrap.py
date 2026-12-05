"""Composition root wiring ConfigManager, SQLite, CoreDataHub, BudgetGuard, FalsePositiveAudit, MCP Server, and OpenClaw agent."""

from __future__ import annotations

from dataclasses import dataclass, field
import sys
from typing import Callable

from fastapi import FastAPI

from zeronoise.adapters.agent_memory import MarkdownAgentMemory
from zeronoise.adapters.dpapi_secrets import BaseSecretBackend, SecretManager, WindowsDpapiBackend
from zeronoise.adapters.engines.base import EngineRegistry
from zeronoise.adapters.engines.google import GoogleGeminiEngine
from zeronoise.adapters.engines.openai_compat import OpenAICompatEngine
from zeronoise.adapters.http.app import build_fastapi_app
from zeronoise.adapters.network.proxy import InProcessNetworkController
from zeronoise.adapters.network.windows_env import WindowsCaManager, WindowsSystemProxyManager
from zeronoise.adapters.scene_hub import (
    CoreDataHub,
    InMemorySceneHub,
    LiveLogHub,
    attach_hub_event_log_bridge,
    attach_python_log_handler,
)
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
from zeronoise.adapters.windows.system_workers import HkcuRegistryAdapter, WinRtNotificationAdapter
from zeronoise.config import ConfigManager, EnvOverrides
from zeronoise.core.application.audit import FalsePositiveAuditService
from zeronoise.core.application.budget import BudgetGuardService
from zeronoise.core.application.discovery import RuleDiscoveryService
from zeronoise.core.application.mcp_and_agent import ModeratorAgentService, ZeroNoiseMcpServer
from zeronoise.core.application.memory import FeedbackService, SemanticMemoryService
from zeronoise.core.application.pipeline import DecisionPipeline
from zeronoise.core.application.stages import (
    AiProviderStage,
    CacheStage,
    FastRulesStage,
    SemanticMemoryStage,
)
from zeronoise.core.application.windows_services import (
    EffectivePolicyStore,
    HygieneService,
    NotificationService,
)
from zeronoise.core.domain.models import HubEvent
from zeronoise.core.ports import AiEngine, HkcuRegistryPort, NotificationListenerPort
from zeronoise.runtime_paths import log_file_path


@dataclass
class AppContainer:
    config_manager: ConfigManager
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
    agent_memory: MarkdownAgentMemory
    data_hub: CoreDataHub
    log_hub: LiveLogHub
    network_controller: InProcessNetworkController
    policy_store: EffectivePolicyStore
    semantic_service: SemanticMemoryService
    engines: EngineRegistry
    scene_hub: InMemorySceneHub
    pipeline: DecisionPipeline
    feedback_service: FeedbackService
    fp_audit_service: FalsePositiveAuditService
    discovery_service: RuleDiscoveryService
    hygiene_service: HygieneService
    notification_service: NotificationService
    notification_listener: NotificationListenerPort | None
    mcp_server: ZeroNoiseMcpServer
    agent_service: ModeratorAgentService
    shutdown_callbacks: list[Callable[[], None]] = field(default_factory=list)


def build_container(
    env: EnvOverrides | None = None,
    *,
    config_manager: ConfigManager | None = None,
    engines_override: dict[str, AiEngine] | None = None,
    secret_backend: BaseSecretBackend | None = None,
    registry_adapter: HkcuRegistryPort | None = None,
    notification_listener: NotificationListenerPort | None = None,
) -> AppContainer:
    cfg_mgr = config_manager or ConfigManager(env)
    active_env = cfg_mgr.env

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

    agent_memory = MarkdownAgentMemory(cfg_mgr.agent_memory_dir)
    agent_memory.ensure_initialized()

    data_hub = CoreDataHub()
    log_hub = LiveLogHub(
        data_hub=data_hub,
        file_path=log_file_path("zeronoise", cfg_mgr.data_dir),
    )
    attach_python_log_handler(log_hub)
    attach_hub_event_log_bridge(data_hub, log_hub)

    manage_sys_proxy = secret_backend is None
    proxy_manager = WindowsSystemProxyManager(cfg_mgr.data_dir, enabled=manage_sys_proxy)
    ca_manager = WindowsCaManager()
    network_controller = InProcessNetworkController(
        config_manager=cfg_mgr,
        data_hub=data_hub,
        log_hub=log_hub,
        api_token=api_token,
        proxy_manager=proxy_manager,
        ca_manager=ca_manager,
    )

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

    policy = policy_store.get_policy()
    runtime = cfg_mgr.get_runtime()
    active_profile = policy.active_profile()

    semantic_service = SemanticMemoryService(vector_repo, dim=active_profile.embed_dim)
    scene_hub = InMemorySceneHub(
        on_change=lambda snap: data_hub.publish(
            HubEvent(type="scene.updated", topic="scene", source="scene_hub", payload=snap.to_dict())
        )
    )

    if engines_override is not None:
        engine_map = dict(engines_override)
        for eng in engine_map.values():
            if hasattr(eng, "budget_guard") and getattr(eng, "budget_guard", None) is None:
                setattr(eng, "budget_guard", budget_guard)
    else:
        google_profile = policy.engines.get("google")
        openai_profile = policy.engines.get("openai_compat")
        engine_map = {
            "google": GoogleGeminiEngine(
                secret_manager=secret_manager,
                budget_guard=budget_guard,
                max_concurrency=google_profile.max_concurrency if google_profile else 4,
            ),
            "openai_compat": OpenAICompatEngine(
                base_url=runtime.openai_base_url,
                secret_manager=secret_manager,
                max_concurrency=openai_profile.max_concurrency if openai_profile else 4,
            ),
        }

    engine_registry = EngineRegistry(engine_map, secret_manager)

    stages = [
        CacheStage(cache_repo),
        FastRulesStage(),
        SemanticMemoryStage(semantic_service),
        AiProviderStage(semantic_service=semantic_service, vector_store=vector_repo),
    ]
    pipeline = DecisionPipeline(
        stages=stages,
        policy_store=policy_store,
        cache=cache_repo,
        event_log=event_repo,
        engines=engine_registry,
        scene_hub=scene_hub,
        rule_store=rule_store,
        data_hub=data_hub,
        budget_guard=budget_guard,
        config_control=cfg_mgr,
    )
    feedback_service = FeedbackService(
        policy_store=policy_store,
        cache=cache_repo,
        semantic_service=semantic_service,
        engines=engine_registry,
    )
    fp_audit_service = FalsePositiveAuditService(
        policy_store=policy_store,
        event_log=event_repo,
        rule_store=rule_store,
        cache=cache_repo,
        feedback_service=feedback_service,
        engines=engine_registry,
        data_hub=data_hub,
        budget_guard=budget_guard,
    )
    discovery_service = RuleDiscoveryService(
        policy_store=policy_store,
        config_control=cfg_mgr,
        rule_store=rule_store,
        inspection_store=inspection_repo,
        event_log=event_repo,
        cache=cache_repo,
        agent_memory=agent_memory,
        engines=engine_registry,
        data_hub=data_hub,
        budget_guard=budget_guard,
    )

    reg: HkcuRegistryPort = registry_adapter or HkcuRegistryAdapter()
    listener: NotificationListenerPort | None = (
        notification_listener
        if notification_listener is not None
        else (WinRtNotificationAdapter() if sys.platform == "win32" else None)
    )

    hygiene_service = HygieneService(
        config_control=cfg_mgr,
        registry=reg,
        backup_store=hygiene_backup_repo,
        data_hub=data_hub,
    )
    notification_service = NotificationService(
        config_control=cfg_mgr,
        pipeline=pipeline,
        digest_store=digest_repo,
        listener=listener,
        data_hub=data_hub,
    )
    mcp_server = ZeroNoiseMcpServer(
        config_control=cfg_mgr,
        effective_policy_store=policy_store,
        rule_store=rule_store,
        cache=cache_repo,
        event_log=event_repo,
        data_hub=data_hub,
        scene_hub=scene_hub,
        agent_memory=agent_memory,
        hygiene_service=hygiene_service,
        notification_service=notification_service,
        digest_store=digest_repo,
        feedback_service=feedback_service,
        budget_guard=budget_guard,
        fp_audit_service=fp_audit_service,
        discovery_service=discovery_service,
    )
    agent_service = ModeratorAgentService(
        mcp_server=mcp_server,
        config_control=cfg_mgr,
        rule_store=rule_store,
        agent_memory=agent_memory,
        engines=engine_registry,
        data_hub=data_hub,
        budget_guard=budget_guard,
    )

    return AppContainer(
        config_manager=cfg_mgr,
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
        agent_memory=agent_memory,
        data_hub=data_hub,
        log_hub=log_hub,
        network_controller=network_controller,
        policy_store=policy_store,
        semantic_service=semantic_service,
        engines=engine_registry,
        scene_hub=scene_hub,
        pipeline=pipeline,
        feedback_service=feedback_service,
        fp_audit_service=fp_audit_service,
        discovery_service=discovery_service,
        hygiene_service=hygiene_service,
        notification_service=notification_service,
        notification_listener=listener,
        mcp_server=mcp_server,
        agent_service=agent_service,
    )


def create_app(
    env: EnvOverrides | None = None,
    *,
    config_manager: ConfigManager | None = None,
    engines_override: dict[str, AiEngine] | None = None,
    secret_backend: BaseSecretBackend | None = None,
    registry_adapter: HkcuRegistryPort | None = None,
    notification_listener: NotificationListenerPort | None = None,
) -> FastAPI:
    container = build_container(
        env=env,
        config_manager=config_manager,
        engines_override=engines_override,
        secret_backend=secret_backend,
        registry_adapter=registry_adapter,
        notification_listener=notification_listener,
    )
    return build_fastapi_app(container)
