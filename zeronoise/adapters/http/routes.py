"""Consolidated HTTP, WebSocket, and Shell UI route handlers backed by ModelRouter & PipelineOrchestrator."""

from __future__ import annotations

import asyncio
import base64
import html
from pathlib import Path
import secrets
import time
from typing import Any

from fastapi import Body, FastAPI, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import ValidationError

from zeronoise import __version__
from zeronoise.adapters.http.schemas import (
    AbstractTestDTO,
    ActiveWindowDTO,
    AgentConfigPatchDTO,
    BudgetConfigPatchDTO,
    ClassifyRequestDTO,
    ClassifyResponseDTO,
    DecisionDTO,
    EngineKeyRequestDTO,
    EngineKeyTestDTO,
    ExploreApplyDTO,
    ExploreChatDTO,
    ExploreResetDTO,
    FeedbackRequestDTO,
    HygieneActionDTO,
    InspectionSampleCreateDTO,
    InspectionSampleNoteDTO,
    MaskImageUploadDTO,
    NetworkStartDTO,
    NotificationIngestDTO,
    PolicyPatchDTO,
    RuleCreateDTO,
    RuleToggleDTO,
    RuntimePatchDTO,
    TimerActionDTO,
    TimerConfigPatchDTO,
    WindowsConfigPatchDTO,
    WorkerRegisterDTO,
)
from zeronoise.adapters.network.windows_env import (
    detect_active_vpn_adapters,
    detect_browser_proxy_extensions,
    discover_browser_proxy_hosts,
    find_mitmdump_executable,
    is_local_redirector_available,
    is_mitmproxy_inprocess_available,
    is_windows_admin,
    launch_elevated_network_worker,
)
from zeronoise.core.domain.audit import deduplicate_similar_items
from zeronoise.core.domain.models import (
    ActiveWindowContext,
    BBox,
    HubEvent,
    Observation,
    ToastNotification,
    VALID_RULE_KINDS,
    describe_rule_human,
    extract_enabled_window_region_rules,
    format_window_region_rule,
    normalize_domain,
    parse_window_region_rule,
)
from zeronoise.core.domain.scoring import check_domain
from zeronoise.runtime_paths import resource_path


SHELL_DIR = resource_path("zeronoise", "adapters", "http", "shell")
ASSETS_DIR = resource_path("assets")
ALLOWED_SHELL_STATIC_FILES = frozenset({"shell.js", "shell.css", "icon.png"})


def register_routes(app: FastAPI, container: Any, auth_dep: Any) -> None:
    """Registers unified desktop shell, data hub, rules, inspector, logs, models, and network routes."""

    def _publish_rules_updated(payload: dict[str, Any]) -> None:
        enriched = dict(payload)
        policy = container.policy_store.get_policy()
        sem_metrics = container.semantic_service.metrics()
        enriched["window_region_rules"] = extract_enabled_window_region_rules(
            container.rule_store.list_rules(enabled_only=True)
        )
        enriched["policy"] = {
            "mode": policy.mode,
            "censorship_mode": policy.censorship_mode,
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
        }
        container.network_controller.invalidate_policy_cache()
        container.data_hub.publish(
            HubEvent(type="rules.updated", topic="rules", source="http", payload=enriched)
        )

    @app.get("/", response_class=HTMLResponse)
    def root_shell() -> HTMLResponse:
        return desktop_shell()

    @app.get("/shell", response_class=HTMLResponse)
    def desktop_shell() -> HTMLResponse:
        index_path = SHELL_DIR / "index.html"
        if not index_path.exists():
            return HTMLResponse("<h1>ZeroNoise Shell missing</h1>", status_code=404)
        raw_html = index_path.read_text(encoding="utf-8")
        rendered = raw_html.replace("__ZN_TOKEN__", html.escape(container.api_token, quote=True))
        return HTMLResponse(rendered)

    @app.get("/favicon.ico")
    def favicon_ico() -> FileResponse:
        ico = (ASSETS_DIR / "zeronoise.ico").resolve()
        if not ico.exists():
            raise HTTPException(status_code=404, detail="Icon not found")
        return FileResponse(ico, media_type="image/x-icon")

    @app.get("/shell/static/{filename}")
    def shell_static_asset(filename: str) -> FileResponse:
        if filename not in ALLOWED_SHELL_STATIC_FILES:
            raise HTTPException(status_code=404, detail="Asset not found")
        if filename == "icon.png":
            png = (ASSETS_DIR / "zeronoise.png").resolve()
            if not png.exists():
                raise HTTPException(status_code=404, detail="Icon not found")
            return FileResponse(png, media_type="image/png")
        asset = (SHELL_DIR / filename).resolve()
        if asset.parent != SHELL_DIR.resolve() or not asset.exists():
            raise HTTPException(status_code=404, detail="Asset not found")
        media = "application/javascript; charset=utf-8" if filename.endswith(".js") else "text/css; charset=utf-8"
        return FileResponse(asset, media_type=media)

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {"status": "ok", "version": __version__}

    @app.get("/api/status", dependencies=[auth_dep])
    def status() -> dict[str, Any]:
        policy = container.policy_store.get_policy()
        profile = policy.active_profile()
        agent_cfg = container.config_manager.get_agent()
        models = container.model_router.list_models()
        return {
            "status": "ok",
            "version": __version__,
            "mode": policy.mode,
            "censorship_mode": policy.censorship_mode,
            "active_engine": policy.active_engine,
            "active_profile": profile.to_dict(),
            "secret_backend": container.secret_manager.backend_name,
            "engine_configured": container.model_router.is_configured("llm", profile.provider),
            "models": models,
            "engines": [m for m in models if m.get("kind") == "llm"],
            "stages": container.orchestrator.stage_names(),
            "semantic_memory": container.semantic_service.metrics(),
            "overlay_objects": container.scene_hub.snapshot().count,
            "agent": agent_cfg.to_dict(),
            "timer": container.timer_service.snapshot().to_dict() if container.timer_service is not None else {},
            "budget": container.budget_guard.snapshot().to_dict(),
            "funnel": container.event_repo.layer_funnel_stats(),
            "workers_count": len(container.data_hub.list_workers()),
        }

    @app.get("/api/models", dependencies=[auth_dep])
    def list_models() -> dict[str, Any]:
        local_emb_status = container.local_embedder.status() if container.local_embedder is not None else {}
        return {
            "active_provider": container.model_router.active_provider(),
            "embedding_is_local": container.model_router.embedding_is_local(),
            "local_embedder": local_emb_status,
            "stages": container.orchestrator.stage_names(),
            "models": container.model_router.list_models(),
        }

    @app.get("/api/models/local-embed/status", dependencies=[auth_dep])
    def local_embed_status() -> dict[str, Any]:
        if container.local_embedder is None:
            return {"ready": False, "runtime_available": False, "downloaded": False}
        return container.local_embedder.status()

    @app.post("/api/models/local-embed/download", dependencies=[auth_dep])
    async def local_embed_download() -> dict[str, Any]:
        if container.local_embedder is None:
            raise HTTPException(status_code=503, detail="Local embedder not configured")
        res = await container.local_embedder.download_model()
        if res.get("ready"):
            dim = int(res.get("dim") or 312)
            mig = await container.semantic_service.migrate_and_prune_dim(
                target_dim=dim,
                model_router=container.model_router,
                model_name=str(res.get("preset") or ""),
                reembed_user=True,
            )
            await asyncio.to_thread(container.cache_repo.clear)
            res["migration"] = mig
            container.log_hub.emit(
                "INFO",
                "ai",
                f"Локальный ONNX-эмбеддер готов ({res.get('preset')}, dim={dim}; "
                f"перенесено user={mig['reembedded_user']}, очищено старых={mig['pruned_stale']})",
            )
        return res

    @app.get("/api/hub/state", dependencies=[auth_dep])
    def hub_state() -> dict[str, Any]:
        return container.build_state_snapshot()

    @app.get("/api/workers", dependencies=[auth_dep])
    def list_workers() -> dict[str, Any]:
        return {"workers": [w.to_dict() for w in container.data_hub.list_workers()]}

    @app.post("/api/workers/register", dependencies=[auth_dep])
    def register_worker(req: WorkerRegisterDTO) -> dict[str, Any]:
        info = container.data_hub.register_worker(
            worker_id=req.worker_id,
            role=req.role,
            pid=req.pid,
            metrics=req.metrics,
        )
        return info.to_dict()

    @app.post("/api/workers/heartbeat", dependencies=[auth_dep])
    def heartbeat_worker(req: WorkerRegisterDTO) -> dict[str, Any]:
        info = container.data_hub.heartbeat_worker(
            worker_id=req.worker_id,
            role=req.role,
            pid=req.pid,
            metrics=req.metrics,
            last_error=req.last_error,
        )
        return info.to_dict()

    @app.post("/api/window/active", dependencies=[auth_dep])
    def update_active_window(req: ActiveWindowDTO) -> dict[str, Any]:
        box = BBox(x=req.bbox.x, y=req.bbox.y, w=req.bbox.w, h=req.bbox.h) if req.bbox else None
        ctx = container.data_hub.update_active_window(
            ActiveWindowContext(
                hwnd=req.hwnd,
                pid=req.pid,
                process_name=req.process_name,
                title=req.title,
                bbox=box,
            )
        )
        return ctx.to_dict()

    @app.put("/api/secrets/engine-key", dependencies=[auth_dep])
    async def update_engine_key(req: EngineKeyRequestDTO) -> dict[str, Any]:
        container.secret_manager.set_engine_key(req.provider, req.api_key)
        await asyncio.to_thread(container.cache_repo.clear)
        return {
            "provider": req.provider,
            "secret_backend": container.secret_manager.backend_name,
            "configured": container.secret_manager.has_engine_key(req.provider),
            "key_masked": container.secret_manager.masked_engine_key(req.provider),
        }

    @app.post("/api/secrets/test-engine-key", dependencies=[auth_dep])
    async def test_engine_key(req: EngineKeyTestDTO) -> dict[str, Any]:
        policy = container.policy_store.get_policy()
        profile = policy.engines.get(req.provider) or policy.active_profile()
        candidate = req.api_key if (req.api_key or "").strip() else container.secret_manager.get_engine_key(req.provider)
        return await container.model_router.verify_provider_key(req.provider, candidate, profile=profile)

    @app.post("/api/cache/clear", dependencies=[auth_dep])
    async def clear_cache() -> dict[str, int]:
        removed = await asyncio.to_thread(container.cache_repo.clear)
        return {"cleared": removed}

    @app.post("/api/system/full-reset", dependencies=[auth_dep])
    async def full_system_reset() -> dict[str, Any]:
        """Wipes all rules, semantic vectors, cache, history, samples, overlays, and policy filters while preserving DPAPI keys & CA."""
        rules_cleared = await asyncio.to_thread(container.rule_store.clear_all)
        vectors_cleared = await asyncio.to_thread(container.semantic_service.clear_all)
        cache_cleared = await asyncio.to_thread(container.cache_repo.clear)
        events_cleared = await asyncio.to_thread(container.event_repo.clear_all)
        samples_cleared = await asyncio.to_thread(container.inspection_repo.clear_samples)
        notifs_cleared = await asyncio.to_thread(container.digest_repo.clear)
        overlays_cleared = container.scene_hub.clear()
        logs_cleared = container.log_hub.clear()
        if container.explore_agent is not None:
            await asyncio.to_thread(container.explore_agent.reset_session, clear_samples=False)

        container.config_manager.reset_policy_filters()
        container.policy_store.invalidate_cache()
        effective = container.policy_store.get_policy()
        container.network_controller.invalidate_policy_cache()

        container.data_hub.publish(
            HubEvent(
                type="policy.updated",
                topic="policy",
                source="full_reset",
                payload=effective.to_dict(),
            )
        )
        _publish_rules_updated({"full_reset": True, "cleared": rules_cleared})
        container.log_hub.emit(
            "INFO",
            "system",
            f"Выполнен полный сброс: правил={rules_cleared}, векторов={vectors_cleared}, событий={events_cleared}",
        )
        return {
            "reset": True,
            "rules_cleared": rules_cleared,
            "vectors_cleared": vectors_cleared,
            "cache_cleared": cache_cleared,
            "events_cleared": events_cleared,
            "samples_cleared": samples_cleared,
            "notifications_cleared": notifs_cleared,
            "overlays_cleared": overlays_cleared,
            "logs_cleared": logs_cleared,
            "policy": effective.to_dict(),
        }

    @app.get("/api/stats", dependencies=[auth_dep])
    async def stats() -> dict[str, Any]:
        st = await asyncio.to_thread(container.event_repo.stats)
        st["semantic_memory"] = container.semantic_service.metrics()
        st["models"] = container.model_router.list_models()
        st["engines"] = [m for m in st["models"] if m.get("kind") == "llm"]
        st["funnel"] = await asyncio.to_thread(container.event_repo.layer_funnel_stats)
        st["budget"] = container.budget_guard.snapshot().to_dict()
        st["recent_events"] = await asyncio.to_thread(container.event_repo.recent, 50)
        return st

    @app.post("/api/classify", response_model=ClassifyResponseDTO, dependencies=[auth_dep])
    async def classify(req: ClassifyRequestDTO) -> ClassifyResponseDTO:
        domain_obs = [item.to_domain() for item in req.items]
        results = await container.orchestrator.classify_batch(
            domain_obs,
            fast_only=req.fast_only,
            force_cloud=req.force_cloud,
        )
        return ClassifyResponseDTO(results=[DecisionDTO.from_domain(r) for r in results])

    @app.get("/api/check-domain", dependencies=[auth_dep])
    async def check_domain_endpoint(
        domain: str = Query(..., min_length=1),
        source: str = Query("dns"),
    ) -> dict[str, Any]:
        policy = container.policy_store.get_policy()
        if policy.mode == "paused":
            return {"domain": domain, "verdict": "ALLOW", "category": "пауза", "reason": "Фильтр на паузе"}
        res = check_domain(domain, policy)
        if res.verdict == "BLOCK":
            await asyncio.to_thread(
                container.event_repo.log,
                source=source,
                app_or_domain=domain,
                url=domain,
                title=domain,
                verdict="BLOCK",
                action="NET_BLOCK",
                noise_score=0.99,
                confidence=0.99,
                category=res.category,
                reason=res.reason,
                engine_layer="fast_rules",
                cache_hit=False,
            )
        return {
            "domain": domain,
            "verdict": res.verdict,
            "category": res.category,
            "reason": res.reason,
        }

    @app.get("/api/policy", dependencies=[auth_dep])
    def get_policy() -> dict[str, Any]:
        return container.policy_store.get_policy().to_dict()

    @app.put("/api/policy", dependencies=[auth_dep])
    async def update_policy(req: PolicyPatchDTO) -> dict[str, Any]:
        patch = req.model_dump(exclude_unset=True)
        try:
            updated = container.policy_store.update_policy(patch)
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail=exc.errors(include_context=False)) from exc
        # Use the REAL runtime embedding dim (local ONNX rubert-tiny2 = 312) instead of the profile default (256),
        # otherwise a pure mode switch (pause/resume) reloads the memory with 0 vectors of the wrong dimension.
        container.semantic_service.ensure_dim(
            container.model_router.effective_embed_dim(updated.active_profile().embed_dim)
        )
        container.network_controller.invalidate_policy_cache()
        await asyncio.to_thread(container.cache_repo.clear)
        return updated.to_dict()

    @app.get("/api/rules", dependencies=[auth_dep])
    async def list_rules(enabled_only: bool = Query(False)) -> dict[str, Any]:
        items = await asyncio.to_thread(container.rule_store.list_rules, enabled_only=enabled_only)
        out: list[dict[str, Any]] = []
        for r in items:
            d = r.to_dict()
            d["human"] = describe_rule_human(r.kind, r.value, r.reason)
            out.append(d)
        return {"rules": out}

    @app.post("/api/rules", dependencies=[auth_dep])
    async def add_rule(req: RuleCreateDTO) -> dict[str, Any]:
        kind = str(req.kind).strip()
        if kind not in VALID_RULE_KINDS:
            raise HTTPException(status_code=400, detail=f"Unsupported rule kind: {kind!r}")
        raw_val = (req.value or "").strip()
        if not raw_val:
            raise HTTPException(status_code=400, detail="Rule value cannot be empty")
        if kind in {"hard_block_domain", "blocked_domain", "allowed_domain"}:
            value = normalize_domain(raw_val) or raw_val.lower()
        elif kind == "blocked_window_region":
            parsed_reg = parse_window_region_rule(raw_val)
            if parsed_reg is None:
                raise HTTPException(status_code=400, detail="Invalid blocked_window_region JSON")
            value = format_window_region_rule(**parsed_reg)
        else:
            value = raw_val

        if kind in {"hard_block_domain", "blocked_domain"} and container.config_manager.get_network().is_sni_bypassed(value):
            raise HTTPException(
                status_code=400,
                detail=f"Protected domain cannot be blocked (sni_bypass_hosts): {value}",
            )

        entry = await asyncio.to_thread(
            container.rule_store.add_rule,
            kind=kind,
            value=value,
            origin=req.origin or "user",
            confidence=float(req.confidence),
            reason=(req.reason or "Добавлено пользователем")[:240],
        )
        cleared = await asyncio.to_thread(container.cache_repo.clear)
        res = {"rule": entry.to_dict(), "cache_cleared": cleared}
        _publish_rules_updated(res)
        return res

    @app.delete("/api/rules/{rule_id}", dependencies=[auth_dep])
    async def delete_rule(rule_id: int) -> dict[str, Any]:
        deleted = await asyncio.to_thread(container.rule_store.delete_rule, rule_id)
        if not deleted:
            raise HTTPException(status_code=404, detail=f"Rule {rule_id} not found")
        cleared = await asyncio.to_thread(container.cache_repo.clear)
        res = {"deleted_rule_id": rule_id, "cache_cleared": cleared}
        _publish_rules_updated(res)
        return res

    @app.delete("/api/rules", dependencies=[auth_dep])
    async def clear_all_rules() -> dict[str, Any]:
        items = await asyncio.to_thread(container.rule_store.list_rules, enabled_only=False)
        removed = 0
        for r in items:
            if await asyncio.to_thread(container.rule_store.delete_rule, r.id):
                removed += 1
        cleared = await asyncio.to_thread(container.cache_repo.clear)
        _publish_rules_updated({"cleared": removed, "cache_cleared": cleared})
        container.log_hub.emit("INFO", "filter", f"Удалены все правила ({removed})")
        return {"cleared": removed}

    @app.patch("/api/rules/{rule_id}", dependencies=[auth_dep])
    async def toggle_rule(rule_id: int, req: RuleToggleDTO) -> dict[str, Any]:
        ok = await asyncio.to_thread(container.rule_store.set_rule_enabled, rule_id, req.enabled)
        if not ok:
            raise HTTPException(status_code=404, detail="Rule not found")
        cleared = await asyncio.to_thread(container.cache_repo.clear)
        res = {"rule_id": rule_id, "enabled": req.enabled, "cache_cleared": cleared}
        _publish_rules_updated(res)
        return res

    @app.get("/api/runtime", dependencies=[auth_dep])
    def get_runtime() -> dict[str, Any]:
        rt = container.config_manager.get_runtime()
        models = container.model_router.list_models()
        return {
            "runtime": rt.model_dump(),
            "models": models,
            "engines": [m for m in models if m.get("kind") == "llm"],
        }

    @app.put("/api/runtime", dependencies=[auth_dep])
    def update_runtime(req: RuntimePatchDTO) -> dict[str, Any]:
        patch = req.model_dump(exclude_unset=True)
        try:
            updated = container.config_manager.update_runtime(patch)
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail=exc.errors(include_context=False)) from exc
        if "openai_base_url" in patch:
            container.model_router.set_openai_base_url(updated.openai_base_url)
        models = container.model_router.list_models()
        payload = {
            "runtime": updated.model_dump(),
            "models": models,
            "engines": [m for m in models if m.get("kind") == "llm"],
        }
        container.data_hub.publish(
            HubEvent(type="config.updated", topic="config", source="http", payload={"section": "runtime", "runtime": payload["runtime"]})
        )
        return payload

    @app.get("/api/inspector/samples", dependencies=[auth_dep])
    async def list_inspector_samples(
        status: str | None = Query(default=None),
        limit: int = Query(50, ge=1, le=200),
        include_crop: bool = Query(True),
    ) -> dict[str, Any]:
        items = await asyncio.to_thread(container.inspection_repo.list_samples, status=status, limit=limit)
        return {"samples": [s.to_dict(include_crop=include_crop) for s in items]}

    @app.post("/api/inspector/samples", dependencies=[auth_dep])
    async def add_inspector_sample(req: InspectionSampleCreateDTO) -> dict[str, Any]:
        sample = await asyncio.to_thread(
            container.inspection_repo.add_sample,
            process_name=req.process_name,
            window_title=req.window_title,
            hwnd=req.hwnd,
            rx=req.rx,
            ry=req.ry,
            rw=req.rw,
            rh=req.rh,
            pixel_x=req.pixel_x,
            pixel_y=req.pixel_y,
            pixel_w=req.pixel_w,
            pixel_h=req.pixel_h,
            uia_name=req.uia_name,
            uia_control_type=req.uia_control_type,
            uia_automation_id=req.uia_automation_id,
            note=req.note,
            crop_b64=req.crop_b64,
        )
        payload = sample.to_dict(include_crop=False)
        container.data_hub.publish(
            HubEvent(type="inspector.sample_added", topic="shell", source="inspector", payload=payload)
        )
        return {"sample": sample.to_dict(include_crop=True)}

    @app.patch("/api/inspector/samples/{sample_id}", dependencies=[auth_dep])
    async def update_inspector_sample_note(sample_id: int, req: InspectionSampleNoteDTO) -> dict[str, Any]:
        ok = await asyncio.to_thread(container.inspection_repo.update_sample_note, sample_id, req.note)
        if not ok:
            raise HTTPException(status_code=404, detail="Sample not found")
        return {"sample_id": sample_id, "note": req.note}

    @app.delete("/api/inspector/samples/{sample_id}", dependencies=[auth_dep])
    async def delete_inspector_sample(sample_id: int) -> dict[str, Any]:
        ok = await asyncio.to_thread(container.inspection_repo.delete_sample, sample_id)
        if not ok:
            raise HTTPException(status_code=404, detail="Sample not found")
        return {"deleted_id": sample_id}

    @app.delete("/api/inspector/samples", dependencies=[auth_dep])
    async def clear_inspector_samples() -> dict[str, int]:
        removed = await asyncio.to_thread(container.inspection_repo.clear_samples)
        return {"cleared": removed}

    @app.post("/api/inspector/session/start", dependencies=[auth_dep])
    def start_inspector_session() -> dict[str, Any]:
        container.data_hub.publish(
            HubEvent(type="inspector.start", topic="shell", source="http", payload={"active": True})
        )
        return {"started": True}

    @app.post("/api/inspector/session/stop", dependencies=[auth_dep])
    def stop_inspector_session() -> dict[str, Any]:
        container.data_hub.publish(
            HubEvent(type="inspector.stopped", topic="shell", source="inspector", payload={"active": False})
        )
        return {"stopped": True}

    @app.get("/api/explore/session", dependencies=[auth_dep])
    async def get_explore_session() -> dict[str, Any]:
        if container.explore_agent is None:
            raise HTTPException(status_code=503, detail="Explore agent unavailable")
        snap = container.explore_agent.snapshot()
        samples = await asyncio.to_thread(container.inspection_repo.list_samples, limit=30)
        snap["samples_count"] = len(samples)
        return snap

    @app.post("/api/explore/session/reset", dependencies=[auth_dep])
    async def reset_explore_session(req: ExploreResetDTO = Body(default_factory=ExploreResetDTO)) -> dict[str, Any]:
        if container.explore_agent is None:
            raise HTTPException(status_code=503, detail="Explore agent unavailable")
        snap = await asyncio.to_thread(container.explore_agent.reset_session, clear_samples=req.clear_samples)
        return snap

    @app.post("/api/explore/chat", dependencies=[auth_dep])
    async def explore_chat(req: ExploreChatDTO) -> dict[str, Any]:
        if container.explore_agent is None:
            raise HTTPException(status_code=503, detail="Explore agent unavailable")
        try:
            res = await container.explore_agent.chat(req.message, include_images=req.include_images)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        container.log_hub.emit(
            "INFO",
            "ai",
            f"Исследование [{res.get('provider', '')}] ({res.get('latency_ms', 0)} мс): "
            f"предложено действий {len(res.get('proposed_actions') or [])}",
        )
        return res

    @app.post("/api/explore/apply", dependencies=[auth_dep])
    async def explore_apply(req: ExploreApplyDTO = Body(default_factory=ExploreApplyDTO)) -> dict[str, Any]:
        if container.explore_agent is None:
            raise HTTPException(status_code=503, detail="Explore agent unavailable")
        res = await container.explore_agent.apply_actions(req.action_ids)
        if res.get("applied"):
            container.log_hub.emit("INFO", "filter", f"Исследование: применено действий ({len(res['applied'])})")
        return res

    @app.post("/api/explore/rollback", dependencies=[auth_dep])
    async def explore_rollback() -> dict[str, Any]:
        if container.explore_agent is None:
            raise HTTPException(status_code=503, detail="Explore agent unavailable")
        res = await container.explore_agent.rollback_session()
        if res.get("rolled_back"):
            container.log_hub.emit("INFO", "filter", f"Исследование: откат действий ({res['rolled_back']})")
        return res

    @app.post("/api/blocking/test-abstract", dependencies=[auth_dep])
    async def test_abstract_blocking(req: AbstractTestDTO) -> dict[str, Any]:
        """Simulates classification via PipelineOrchestrator with isolated policy_override (zero global mutation)."""
        clean_txt = (req.text or "").strip()
        if not clean_txt:
            raise HTTPException(status_code=400, detail="Введите текст сообщения для проверки")
        temp_pol = container.policy_store.get_policy().model_copy(deep=True)
        if temp_pol.mode == "paused":
            temp_pol.mode = "focus"
        req_desc = (req.description or "").strip()
        if req_desc:
            temp_pol.custom_prompt = req_desc

        t0 = time.perf_counter()
        obs = Observation(
            id=f"abs_test_{secrets.token_hex(4)}",
            source="uia",
            app_or_domain=(req.app_or_domain or "Telegram.exe").strip(),
            title=clean_txt[:300],
            snippet=clean_txt[300:700],
        )
        decisions = await container.orchestrator.classify_batch(
            [obs],
            force_cloud=True,
            policy_override=temp_pol,
            persist=False,
        )
        d = decisions[0]
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        container.log_hub.emit(
            "INFO",
            "ai",
            f"Тест ИИ [{d.layer}] -> {d.verdict} ({d.category}, {latency_ms} мс): {clean_txt[:70]}",
        )
        return {
            "text": clean_txt,
            "verdict": d.verdict,
            "action": d.action,
            "category": d.category,
            "reason": d.reason,
            "layer": d.layer,
            "confidence": d.confidence,
            "latency_ms": latency_ms,
        }

    @app.get("/api/logs", dependencies=[auth_dep])
    def get_logs(limit: int = Query(200, ge=1, le=500), category: str | None = Query(default=None)) -> dict[str, Any]:
        entries = container.log_hub.list_entries(limit=limit, category=category)
        return {"entries": entries, "count": len(entries)}

    @app.delete("/api/logs", dependencies=[auth_dep])
    def clear_logs() -> dict[str, int]:
        return {"cleared": container.log_hub.clear()}

    @app.post("/api/app/shutdown", dependencies=[auth_dep])
    def shutdown_app() -> dict[str, bool]:
        import threading

        container.log_hub.emit("INFO", "system", "Запрошено завершение ZeroNoise")
        callbacks = list(container.shutdown_callbacks)

        def _trigger() -> None:
            for cb in callbacks:
                try:
                    cb()
                except Exception:
                    pass

        if callbacks:
            t = threading.Timer(0.06, _trigger)
            t.daemon = True
            t.start()
        return {"shutting_down": True}

    @app.get("/api/agent/config", dependencies=[auth_dep])
    def get_agent_config() -> dict[str, Any]:
        return container.config_manager.get_agent().to_dict()

    @app.put("/api/agent/config", dependencies=[auth_dep])
    def update_agent_config(req: AgentConfigPatchDTO) -> dict[str, Any]:
        patch = req.model_dump(exclude_unset=True)
        try:
            updated = container.config_manager.update_agent(patch)
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail=exc.errors(include_context=False)) from exc
        payload = updated.to_dict()
        container.data_hub.publish(HubEvent(type="agent.config_updated", topic="agent", source="http", payload=payload))
        return payload

    @app.get("/api/timer", dependencies=[auth_dep])
    def get_timer() -> dict[str, Any]:
        if container.timer_service is None:
            raise HTTPException(status_code=503, detail="Timer service unavailable")
        return container.timer_service.snapshot().to_dict()

    @app.put("/api/timer/config", dependencies=[auth_dep])
    def update_timer_config(req: TimerConfigPatchDTO) -> dict[str, Any]:
        if container.timer_service is None:
            raise HTTPException(status_code=503, detail="Timer service unavailable")
        patch = req.model_dump(exclude_unset=True)
        try:
            snap = container.timer_service.configure(patch)
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail=exc.errors(include_context=False)) from exc
        return snap.to_dict()

    @app.post("/api/timer/action", dependencies=[auth_dep])
    def timer_action(req: TimerActionDTO) -> dict[str, Any]:
        tsvc = container.timer_service
        if tsvc is None:
            raise HTTPException(status_code=503, detail="Timer service unavailable")
        act = req.action
        if act == "start_focus":
            return tsvc.start_focus(req.minutes).to_dict()
        if act == "start_break":
            return tsvc.start_break(req.minutes).to_dict()
        if act == "pause":
            return tsvc.pause().to_dict()
        if act == "resume":
            return tsvc.resume().to_dict()
        if act == "toggle_pause":
            cur = tsvc.snapshot()
            return (tsvc.pause() if cur.running else (tsvc.resume() if cur.paused else tsvc.start_focus(req.minutes))).to_dict()
        if act == "skip":
            return tsvc.skip().to_dict()
        return tsvc.stop().to_dict()

    @app.get("/api/budget", dependencies=[auth_dep])
    def get_budget_status() -> dict[str, Any]:
        return {
            "config": container.config_manager.get_budget().to_dict(),
            "usage": container.budget_guard.snapshot().to_dict(),
        }

    @app.put("/api/budget/config", dependencies=[auth_dep])
    def update_budget_config(req: BudgetConfigPatchDTO) -> dict[str, Any]:
        patch = req.model_dump(exclude_unset=True)
        try:
            updated = container.config_manager.update_budget(patch)
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail=exc.errors(include_context=False)) from exc
        payload = {"config": updated.to_dict(), "usage": container.budget_guard.snapshot().to_dict()}
        container.data_hub.publish(
            HubEvent(type="budget.updated", topic="budget", source="http", payload=payload["usage"])
        )
        return payload

    @app.get("/api/blocked/recent", dependencies=[auth_dep])
    async def list_recent_blocked(
        limit: int = Query(40, ge=1, le=200),
        dedup: bool = Query(True),
    ) -> dict[str, Any]:
        fetch_lim = min(250, limit * 4) if dedup else limit
        rows = await asyncio.to_thread(container.event_repo.list_blocks, limit=fetch_lim, include_resolved=True)
        total_raw = len(rows)
        if dedup:
            clusters = deduplicate_similar_items(
                rows,
                key_fn=lambda r: str(r.get("app_or_domain") or r.get("source") or ""),
                text_fn=lambda r: str(r.get("title") or r.get("url") or r.get("reason") or ""),
                id_fn=lambda r: int(r.get("id") or 0),
                threshold=0.78,
            )
        else:
            clusters = [
                {"item": r, "occurrences": 1, "similar_ids": [int(r.get("id") or 0)]}
                for r in rows
            ]
        items: list[dict[str, Any]] = []
        for cl in clusters[:limit]:
            r = cl["item"]
            items.append(
                {
                    "event_id": int(r.get("id") or 0),
                    "ts": float(r.get("ts") or 0.0),
                    "source": str(r.get("source") or ""),
                    "app_or_domain": str(r.get("app_or_domain") or ""),
                    "url": str(r.get("url") or ""),
                    "title": str(r.get("title") or ""),
                    "action": str(r.get("action") or ""),
                    "category": str(r.get("category") or ""),
                    "reason": str(r.get("reason") or ""),
                    "engine_layer": str(r.get("engine_layer") or ""),
                    "audit_status": str(r.get("audit_status") or ""),
                    "occurrences": int(cl["occurrences"]),
                    "similar_event_ids": list(cl["similar_ids"]),
                }
            )
        return {"items": items, "total_raw": total_raw, "unique_count": len(items)}

    @app.get("/api/windows/config", dependencies=[auth_dep])
    def get_windows_config() -> dict[str, Any]:
        return container.config_manager.get_windows().to_dict()

    @app.put("/api/windows/config", dependencies=[auth_dep])
    def update_windows_config(req: WindowsConfigPatchDTO) -> dict[str, Any]:
        patch = req.model_dump(exclude_unset=True)
        try:
            updated = container.config_manager.update_windows(patch)
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail=exc.errors(include_context=False)) from exc
        payload = updated.to_dict()
        container.data_hub.publish(
            HubEvent(type="config.updated", topic="config", source="http", payload={"section": "windows", "config": payload})
        )
        return payload

    @app.get("/api/windows/mask-image", dependencies=[auth_dep])
    def get_mask_image() -> dict[str, Any]:
        win = container.config_manager.get_windows()
        path = container.config_manager.data_dir / "mask_frame.png"
        exists = path.is_file()
        preview_b64 = ""
        if exists:
            try:
                preview_b64 = base64.b64encode(path.read_bytes()).decode("ascii")
            except OSError:
                exists = False
        return {
            "exists": exists,
            "enabled": bool(win.mask_image_enabled and exists),
            "filename": win.mask_image_name,
            "preview_b64": preview_b64,
        }

    @app.post("/api/windows/mask-image", dependencies=[auth_dep])
    def upload_mask_image(req: MaskImageUploadDTO) -> dict[str, Any]:
        raw_str = (req.image_b64 or "").strip()
        if "," in raw_str and raw_str.lower().startswith("data:image/"):
            raw_str = raw_str.split(",", 1)[1].strip()
        try:
            raw_bytes = base64.b64decode(raw_str, validate=True)
        except Exception as exc:
            raise HTTPException(status_code=400, detail="Некорректные base64-данные изображения") from exc
        if not raw_bytes or len(raw_bytes) > 8 * 1024 * 1024:
            raise HTTPException(status_code=400, detail="Изображение должно быть от 1 байта до 8 МБ")
        if not raw_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
            raise HTTPException(status_code=400, detail="Поддерживается PNG-изображение с заголовком PNG")

        dest = container.config_manager.data_dir / "mask_frame.png"
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp_dest = dest.with_suffix(".png.tmp")
        tmp_dest.write_bytes(raw_bytes)
        tmp_dest.replace(dest)

        clean_name = Path(req.filename or "frame.png").name.strip()[:100] or "frame.png"
        updated = container.config_manager.update_windows(
            {"mask_image_enabled": True, "mask_image_name": clean_name}
        )
        cfg_payload = updated.to_dict()
        cfg_payload["mask_image_rev"] = int(time.time() * 1000)
        container.data_hub.publish(
            HubEvent(
                type="config.updated",
                topic="config",
                source="http",
                payload={"section": "windows", "config": cfg_payload},
            )
        )
        container.log_hub.emit("INFO", "filter", f"Фото для рамки обновлено: {clean_name}")
        return {
            "saved": True,
            "enabled": True,
            "filename": clean_name,
            "size_bytes": len(raw_bytes),
        }

    @app.delete("/api/windows/mask-image", dependencies=[auth_dep])
    def delete_mask_image() -> dict[str, Any]:
        dest = container.config_manager.data_dir / "mask_frame.png"
        try:
            dest.unlink(missing_ok=True)
        except OSError:
            pass
        updated = container.config_manager.update_windows(
            {"mask_image_enabled": False, "mask_image_name": ""}
        )
        cfg_payload = updated.to_dict()
        cfg_payload["mask_image_rev"] = int(time.time() * 1000)
        container.data_hub.publish(
            HubEvent(
                type="config.updated",
                topic="config",
                source="http",
                payload={"section": "windows", "config": cfg_payload},
            )
        )
        container.log_hub.emit("INFO", "filter", "Фото для рамки удалено")
        return {"removed": True}

    @app.get("/api/hygiene/audit", dependencies=[auth_dep])
    async def hygiene_audit() -> dict[str, Any]:
        return {"items": await asyncio.to_thread(container.hygiene_service.audit)}

    @app.post("/api/hygiene/apply", dependencies=[auth_dep])
    async def hygiene_apply(req: HygieneActionDTO = Body(default_factory=HygieneActionDTO)) -> dict[str, Any]:
        return await asyncio.to_thread(
            container.hygiene_service.apply,
            req.tweak_ids,
            risk_level=req.risk_level,
        )

    @app.post("/api/hygiene/rollback", dependencies=[auth_dep])
    async def hygiene_rollback(req: HygieneActionDTO = Body(default_factory=HygieneActionDTO)) -> dict[str, Any]:
        return await asyncio.to_thread(container.hygiene_service.rollback, req.tweak_ids)

    @app.get("/api/notifications", dependencies=[auth_dep])
    async def list_notifications(limit: int = Query(40, ge=1, le=200)) -> dict[str, Any]:
        items = await asyncio.to_thread(container.digest_repo.list_entries, limit)
        win_status = (
            await asyncio.to_thread(container.notification_listener.status)
            if container.notification_listener is not None
            else {"available": False}
        )
        return {"items": [x.to_dict() for x in items], "listener": win_status}

    @app.post("/api/notifications/ingest", dependencies=[auth_dep])
    async def ingest_notification(req: NotificationIngestDTO) -> dict[str, Any]:
        return await container.notification_service.ingest(
            ToastNotification(
                native_id=req.native_id,
                app_id=req.app_id,
                app_name=req.app_name,
                title=req.title,
                body=req.body,
            )
        )

    @app.delete("/api/notifications", dependencies=[auth_dep])
    async def clear_notifications() -> dict[str, int]:
        removed = await asyncio.to_thread(container.digest_repo.clear)
        return {"cleared": removed}

    @app.get("/api/network/status", dependencies=[auth_dep])
    async def get_network_status() -> dict[str, Any]:
        net_cfg = container.config_manager.get_network()
        ca_status = await asyncio.to_thread(container.network_controller.ca_manager.status)
        ctrl_status = await asyncio.to_thread(container.network_controller.status)
        vpn_adapters = ctrl_status.get("vpn_adapters") or detect_active_vpn_adapters(allow_blocking=False)
        workers = container.data_hub.list_workers()
        net_online = bool(ctrl_status.get("running")) or any(
            w.worker_id == "network_mitm" and w.status == "online" for w in workers
        )
        return {
            "enabled": net_cfg.enabled,
            "mode": net_cfg.mode,
            "active_mode": ctrl_status.get("active_mode", ""),
            "is_admin": is_windows_admin(),
            "inprocess_available": is_mitmproxy_inprocess_available(),
            "windivert_available": is_local_redirector_available(),
            "mitmdump_found": find_mitmdump_executable() is not None,
            "target_browsers": net_cfg.target_browser_processes,
            "ca": ca_status,
            "network_worker_online": net_online,
            "controller": ctrl_status,
            "vpn_adapters": vpn_adapters,
            "proxy_extensions": await asyncio.to_thread(detect_browser_proxy_extensions),
            "bypassed_proxy_hosts": sorted(
                set(await asyncio.to_thread(discover_browser_proxy_hosts))
                | set(ctrl_status.get("bypassed_proxy_hosts") or [])
            ),
            "upstream_proxy": ctrl_status.get("upstream_proxy", ""),
        }

    @app.post("/api/network/start", dependencies=[auth_dep])
    async def start_network_interceptor(req: NetworkStartDTO | None = Body(default=None)) -> dict[str, Any]:
        req_mode = req.mode if req is not None else None
        return await asyncio.to_thread(
            container.network_controller.start,
            auto_install_ca=True,
            mode=req_mode,
            allow_fallback=(req_mode is None),
        )

    @app.post("/api/network/stop", dependencies=[auth_dep])
    async def stop_network_interceptor() -> dict[str, Any]:
        return await asyncio.to_thread(container.network_controller.stop)

    @app.post("/api/network/ca/install", dependencies=[auth_dep])
    async def install_network_ca() -> dict[str, Any]:
        res = await asyncio.to_thread(container.network_controller.ca_manager.install)
        if res.get("installed"):
            container.log_hub.emit("INFO", "network", "HTTPS-сертификат ZeroNoise установлен в CurrentUser\\Root")
        container.data_hub.publish(
            HubEvent(type="network.updated", topic="network", source="http", payload={"ca": res})
        )
        return res

    @app.post("/api/network/ca/remove", dependencies=[auth_dep])
    async def remove_network_ca() -> dict[str, Any]:
        res = await asyncio.to_thread(container.network_controller.ca_manager.remove)
        if res.get("removed"):
            container.log_hub.emit("INFO", "network", "HTTPS-сертификат ZeroNoise удалён из CurrentUser\\Root")
        container.data_hub.publish(
            HubEvent(type="network.updated", topic="network", source="http", payload={"ca": res})
        )
        return res

    @app.post("/api/network/start-uac", dependencies=[auth_dep])
    async def start_network_uac() -> dict[str, Any]:
        res = await asyncio.to_thread(
            container.network_controller.start,
            auto_install_ca=True,
            mode="local",
            allow_fallback=False,
        )
        return {"launched": bool(res.get("started")), **res}

    @app.get("/api/feedback", dependencies=[auth_dep])
    async def list_feedback(limit: int = Query(20, ge=1, le=100)) -> dict[str, Any]:
        items = await asyncio.to_thread(container.vector_repo.recent_user_feedback, limit)
        return {"items": items}

    @app.post("/api/feedback", dependencies=[auth_dep])
    async def add_feedback(req: FeedbackRequestDTO) -> dict[str, Any]:
        try:
            return await container.feedback_service.add_feedback(
                text=req.text,
                domain=req.domain,
                app=req.app,
                desired_action=req.desired_action,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.delete("/api/feedback/{vector_id}", dependencies=[auth_dep])
    async def undo_feedback(vector_id: int) -> dict[str, Any]:
        res = await container.feedback_service.undo_feedback(vector_id)
        if res is None:
            raise HTTPException(status_code=404, detail="Vector entry not found")
        return res

    @app.websocket("/ws/hub")
    async def hub_websocket(
        websocket: WebSocket,
        token: str = Query(default=""),
        worker: str = Query(default=""),
        role: str = Query(default="worker"),
        topics: str = Query(default="*"),
    ) -> None:
        if not token or not secrets.compare_digest(token, container.api_token):
            await websocket.close(code=1008)
            return
        await websocket.accept()
        topic_set = {t.strip() for t in topics.split(",") if t.strip()} or {"*"}
        queue = container.data_hub.subscribe(topic_set)
        if worker:
            container.data_hub.register_worker(worker_id=worker, role=role)

        async def _reader() -> None:
            while True:
                msg = await websocket.receive_json()
                if not isinstance(msg, dict):
                    continue
                mtype = str(msg.get("type", ""))
                payload = msg.get("payload") if isinstance(msg.get("payload"), dict) else {}
                if mtype == "heartbeat" and worker:
                    container.data_hub.heartbeat_worker(
                        worker_id=worker,
                        role=role,
                        pid=int(payload.get("pid") or 0),
                        metrics=payload.get("metrics") if isinstance(payload.get("metrics"), dict) else None,
                    )
                elif mtype == "window.changed":
                    box_raw = payload.get("bbox")
                    box = (
                        BBox(
                            x=int(box_raw["x"]),
                            y=int(box_raw["y"]),
                            w=int(box_raw["w"]),
                            h=int(box_raw["h"]),
                        )
                        if isinstance(box_raw, dict)
                        else None
                    )
                    container.data_hub.update_active_window(
                        ActiveWindowContext(
                            hwnd=int(payload.get("hwnd") or 0),
                            pid=int(payload.get("pid") or 0),
                            process_name=str(payload.get("process_name") or ""),
                            title=str(payload.get("title") or ""),
                            bbox=box,
                        )
                    )
                elif mtype in {"frame.toggle", "drawer.toggle"}:
                    container.data_hub.publish(
                        HubEvent(
                            type=mtype,
                            topic="shell",
                            source=worker or "shell_ui",
                            payload=payload,
                        )
                    )

        reader_task = asyncio.create_task(_reader())
        try:
            init_snap = container.build_state_snapshot()
            init_snap["scene"] = container.scene_hub.snapshot().to_dict()
            await websocket.send_json({"type": "hub.snapshot", "topic": "hub", "payload": init_snap})
            while True:
                get_task = asyncio.create_task(queue.get())
                done, _ = await asyncio.wait(
                    {reader_task, get_task},
                    return_when=asyncio.FIRST_COMPLETED,
                )
                if reader_task in done:
                    get_task.cancel()
                    exc = reader_task.exception()
                    if exc is not None:
                        raise exc
                    break
                event_payload = get_task.result()
                await websocket.send_json(event_payload)
        except WebSocketDisconnect:
            pass
        finally:
            reader_task.cancel()
            container.data_hub.unsubscribe(queue)
            if worker:
                container.data_hub.unregister_worker(worker)
