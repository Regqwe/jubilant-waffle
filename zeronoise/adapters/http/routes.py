"""Consolidated HTTP, WebSocket, Shell UI, and MCP route handlers for ZeroNoise Core."""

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
    AgentChatRequestDTO,
    AgentConfigPatchDTO,
    AgentMemoryUpdateDTO,
    BlockingApplyPlanDTO,
    BlockingGenerateDTO,
    BlockingPreviewDTO,
    BudgetConfigPatchDTO,
    ClassifyRequestDTO,
    ClassifyResponseDTO,
    DecisionDTO,
    EngineKeyRequestDTO,
    EngineKeyTestDTO,
    FalsePositiveResolveDTO,
    FalsePositiveRunDTO,
    FeedbackRequestDTO,
    GoalSynthesizeDTO,
    HygieneActionDTO,
    InspectionSampleCreateDTO,
    InspectionSampleNoteDTO,
    InspectorAnalyzeDTO,
    MaskImageUploadDTO,
    NotificationIngestDTO,
    OverlayObjectCreateDTO,
    PolicyPatchDTO,
    RuleCreateDTO,
    RuleToggleDTO,
    RuntimePatchDTO,
    WindowsConfigPatchDTO,
    WorkerRegisterDTO,
)
from zeronoise.adapters.network.windows_env import (
    WindowsCaManager,
    detect_active_vpn_adapters,
    find_mitmdump_executable,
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
    describe_rule_human,
)
from zeronoise.core.domain.scoring import check_domain
from zeronoise.runtime_paths import resource_path, worker_command


SHELL_DIR = resource_path("zeronoise", "adapters", "http", "shell")
DASHBOARD_DIR = SHELL_DIR
ALLOWED_SHELL_STATIC_FILES = frozenset({"shell.js", "shell.css"})


def register_routes(app: FastAPI, container: Any, auth_dep: Any) -> None:
    """Registers unified desktop shell, data hub, blocking discovery, logs, network, and MCP routes."""

    @app.get("/", response_class=HTMLResponse)
    def root_shell() -> HTMLResponse:
        return desktop_shell()

    @app.get("/static/{filename}")
    def static_asset(filename: str) -> FileResponse:
        raise HTTPException(status_code=404, detail="Asset not found")

    @app.get("/shell", response_class=HTMLResponse)
    def desktop_shell() -> HTMLResponse:
        index_path = SHELL_DIR / "index.html"
        if not index_path.exists():
            return HTMLResponse("<h1>ZeroNoise Shell missing</h1>", status_code=404)
        raw_html = index_path.read_text(encoding="utf-8")
        rendered = raw_html.replace("__ZN_TOKEN__", html.escape(container.api_token, quote=True))
        return HTMLResponse(rendered)

    @app.get("/shell/static/{filename}")
    def shell_static_asset(filename: str) -> FileResponse:
        if filename not in ALLOWED_SHELL_STATIC_FILES:
            raise HTTPException(status_code=404, detail="Asset not found")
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
        active_engine = container.engines.get(profile.provider)
        agent_cfg = container.config_manager.get_agent()
        return {
            "status": "ok",
            "version": __version__,
            "mode": policy.mode,
            "censorship_mode": policy.censorship_mode,
            "active_engine": policy.active_engine,
            "active_profile": profile.to_dict(),
            "secret_backend": container.secret_manager.backend_name,
            "engine_configured": active_engine.is_configured(),
            "engines": container.engines.list_providers(),
            "semantic_memory": container.semantic_service.metrics(),
            "overlay_objects": container.scene_hub.snapshot().count,
            "agent": agent_cfg.to_dict(),
            "budget": container.budget_guard.snapshot().to_dict(),
            "funnel": container.event_repo.layer_funnel_stats(),
            "workers_count": len(container.data_hub.list_workers()),
            "pending_count": len(container.rule_store.list_pending(status="pending", limit=200)),
        }

    @app.get("/api/hub/state", dependencies=[auth_dep])
    def hub_state() -> dict[str, Any]:
        return container.mcp_server._build_state_payload()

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
        engine = container.engines.get(req.provider)
        if not hasattr(engine, "verify_key"):
            return {
                "valid": engine.is_configured(),
                "provider": req.provider,
                "status_code": 200 if engine.is_configured() else 0,
                "latency_ms": 0.0,
                "key_masked": container.secret_manager.masked_engine_key(req.provider),
                "had_extra_quotes": False,
            }
        return await engine.verify_key(candidate, profile=profile)  # type: ignore[attr-defined]

    @app.post("/api/cache/clear", dependencies=[auth_dep])
    async def clear_cache() -> dict[str, int]:
        removed = await asyncio.to_thread(container.cache_repo.clear)
        return {"cleared": removed}

    @app.get("/api/stats", dependencies=[auth_dep])
    async def stats() -> dict[str, Any]:
        st = await asyncio.to_thread(container.event_repo.stats)
        st["semantic_memory"] = container.semantic_service.metrics()
        st["engines"] = container.engines.list_providers()
        st["funnel"] = await asyncio.to_thread(container.event_repo.layer_funnel_stats)
        st["budget"] = container.budget_guard.snapshot().to_dict()
        st["recent_events"] = await asyncio.to_thread(container.event_repo.recent, 50)
        return st

    @app.post("/api/classify", response_model=ClassifyResponseDTO, dependencies=[auth_dep])
    async def classify(req: ClassifyRequestDTO) -> ClassifyResponseDTO:
        domain_obs = [item.to_domain() for item in req.items]
        results = await container.pipeline.classify_batch(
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
        res = await container.mcp_server.call_tool("add_rule", req.model_dump())
        if res["isError"]:
            raise HTTPException(status_code=400, detail=res["error"])
        return res["data"]

    @app.delete("/api/rules/{rule_id}", dependencies=[auth_dep])
    async def delete_rule(rule_id: int) -> dict[str, Any]:
        res = await container.mcp_server.call_tool("remove_rule", {"rule_id": rule_id})
        if res["isError"]:
            raise HTTPException(status_code=404, detail=res["error"])
        return res["data"]

    @app.delete("/api/rules", dependencies=[auth_dep])
    async def clear_all_rules() -> dict[str, Any]:
        items = await asyncio.to_thread(container.rule_store.list_rules, enabled_only=False)
        removed = 0
        for r in items:
            res = await container.mcp_server.call_tool("remove_rule", {"rule_id": r.id})
            if not res["isError"]:
                removed += 1
        container.log_hub.emit("INFO", "filter", f"Удалены все правила ({removed})")
        return {"cleared": removed}

    @app.patch("/api/rules/{rule_id}", dependencies=[auth_dep])
    async def toggle_rule(rule_id: int, req: RuleToggleDTO) -> dict[str, Any]:
        ok = await asyncio.to_thread(container.rule_store.set_rule_enabled, rule_id, req.enabled)
        if not ok:
            raise HTTPException(status_code=404, detail="Rule not found")
        cleared = await asyncio.to_thread(container.cache_repo.clear)
        container.data_hub.publish(
            HubEvent(
                type="rules.updated",
                topic="rules",
                source="http",
                payload={
                    "rule_id": rule_id,
                    "enabled": req.enabled,
                    "cache_cleared": cleared,
                    "window_region_rules": container.mcp_server._enabled_window_region_rules(),
                },
            )
        )
        return {"rule_id": rule_id, "enabled": req.enabled, "cache_cleared": cleared}

    @app.get("/api/pending", dependencies=[auth_dep])
    async def list_pending(status: str = Query("pending"), limit: int = Query(50, ge=1, le=200)) -> dict[str, Any]:
        items = await asyncio.to_thread(container.rule_store.list_pending, status=status, limit=limit)
        return {"items": [p.to_dict() for p in items]}

    @app.post("/api/pending/{pending_id}/dismiss", dependencies=[auth_dep])
    async def dismiss_pending(pending_id: int) -> dict[str, Any]:
        ok = await asyncio.to_thread(container.rule_store.mark_pending, pending_id, "dismissed")
        if not ok:
            raise HTTPException(status_code=404, detail="Pending item not found")
        return {"pending_id": pending_id, "status": "dismissed"}

    @app.get("/api/proposals", dependencies=[auth_dep])
    async def list_proposals(status: str | None = Query(default=None), limit: int = Query(50, ge=1, le=200)) -> dict[str, Any]:
        items = await asyncio.to_thread(container.rule_store.list_proposals, status=status, limit=limit)
        return {"proposals": [p.to_dict() for p in items]}

    @app.post("/api/proposals/{proposal_id}/apply", dependencies=[auth_dep])
    async def apply_proposal(proposal_id: int) -> dict[str, Any]:
        res = await container.mcp_server.call_tool("apply_proposal", {"proposal_id": proposal_id})
        if res["isError"]:
            raise HTTPException(status_code=404, detail=res["error"])
        return res["data"]

    @app.post("/api/proposals/{proposal_id}/reject", dependencies=[auth_dep])
    async def reject_proposal(proposal_id: int) -> dict[str, Any]:
        res = await container.mcp_server.call_tool("reject_proposal", {"proposal_id": proposal_id})
        if res["isError"]:
            raise HTTPException(status_code=404, detail=res["error"])
        return res["data"]

    @app.post("/api/proposals/apply-all", dependencies=[auth_dep])
    async def apply_all_proposals() -> dict[str, Any]:
        pending = await asyncio.to_thread(container.rule_store.list_proposals, status="pending", limit=100)
        applied_ids: list[int] = []
        for p in pending:
            res = await container.mcp_server.call_tool("apply_proposal", {"proposal_id": p.id})
            if not res["isError"]:
                applied_ids.append(p.id)
        return {"applied_count": len(applied_ids), "applied_ids": applied_ids}

    @app.get("/api/runtime", dependencies=[auth_dep])
    def get_runtime() -> dict[str, Any]:
        rt = container.config_manager.get_runtime()
        return {"runtime": rt.model_dump(), "engines": container.engines.list_providers()}

    @app.put("/api/runtime", dependencies=[auth_dep])
    def update_runtime(req: RuntimePatchDTO) -> dict[str, Any]:
        patch = req.model_dump(exclude_unset=True)
        try:
            updated = container.config_manager.update_runtime(patch)
        except ValidationError as exc:
            raise HTTPException(status_code=422, detail=exc.errors(include_context=False)) from exc
        if "openai_base_url" in patch:
            eng = container.engines.get("openai_compat")
            if hasattr(eng, "set_base_url"):
                eng.set_base_url(updated.openai_base_url)  # type: ignore[attr-defined]
        payload = {"runtime": updated.model_dump(), "engines": container.engines.list_providers()}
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

    @app.post("/api/inspector/analyze", dependencies=[auth_dep])
    async def analyze_inspector_samples(req: InspectorAnalyzeDTO = Body(default_factory=InspectorAnalyzeDTO)) -> dict[str, Any]:
        return await container.discovery_service.analyze_samples(
            sample_ids=req.sample_ids,
            user_goal=req.user_goal,
            auto_apply=req.auto_apply,
        )

    @app.post("/api/discovery/synthesize", dependencies=[auth_dep])
    async def synthesize_rules_from_goal(req: GoalSynthesizeDTO) -> dict[str, Any]:
        try:
            return await container.discovery_service.synthesize_from_goal(
                goal=req.goal,
                auto_apply=req.auto_apply,
                update_policy_topics=req.update_policy_topics,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/blocking/preview", dependencies=[auth_dep])
    async def preview_blocking_plan(req: BlockingPreviewDTO) -> dict[str, Any]:
        try:
            return await container.discovery_service.preview_blocking_plan(
                description=req.description,
                use_picked_samples=req.use_picked_samples,
                abstract_enabled=req.abstract_enabled,
                sample_scopes=req.sample_scopes,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/blocking/apply-plan", dependencies=[auth_dep])
    async def apply_blocking_plan(req: BlockingApplyPlanDTO) -> dict[str, Any]:
        res = await container.discovery_service.apply_blocking_plan(
            rules=req.rules,
            description=req.description,
            abstract_enabled=req.abstract_enabled,
            blocked_categories=req.blocked_categories,
            allowed_topics=req.allowed_topics,
            mark_sample_ids=req.mark_sample_ids,
        )
        container.log_hub.emit(
            "INFO",
            "filter",
            f"{res.get('summary', 'План блокировки применён')}",
        )
        return res

    @app.post("/api/blocking/generate", dependencies=[auth_dep])
    async def generate_blocking_rules(req: BlockingGenerateDTO) -> dict[str, Any]:
        try:
            res = await container.discovery_service.generate_blocking_rules(
                description=req.description,
                auto_apply=req.auto_apply,
                use_picked_samples=req.use_picked_samples,
                abstract_enabled=req.abstract_enabled,
                sample_scopes=req.sample_scopes,
            )
            container.log_hub.emit(
                "INFO",
                "ai" if res.get("ai_used") else "filter",
                f"{res.get('summary', 'Сгенерированы правила')} (новых правил: {len(res.get('proposals') or [])})",
            )
            return res
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/blocking/test-abstract", dependencies=[auth_dep])
    async def test_abstract_blocking(req: AbstractTestDTO) -> dict[str, Any]:
        clean_txt = (req.text or "").strip()
        if not clean_txt:
            raise HTTPException(status_code=400, detail="Введите текст сообщения для проверки")
        cur_pol = container.policy_store.get_policy()
        temp_patch: dict[str, Any] = {}
        restore_patch: dict[str, Any] = {}
        if cur_pol.mode == "paused":
            temp_patch["mode"] = "focus"
            restore_patch["mode"] = "paused"
        req_desc = (req.description or "").strip()
        if req_desc and req_desc != cur_pol.custom_prompt:
            temp_patch["custom_prompt"] = req_desc
            restore_patch["custom_prompt"] = cur_pol.custom_prompt
        if temp_patch:
            container.policy_store.update_policy(temp_patch)
        t0 = time.perf_counter()
        try:
            obs = Observation(
                id=f"abs_test_{secrets.token_hex(4)}",
                source="uia",
                app_or_domain=(req.app_or_domain or "Telegram.exe").strip(),
                title=clean_txt[:300],
                snippet=clean_txt[300:700],
            )
            decisions = await container.pipeline.classify_batch([obs], force_cloud=True)
            d = decisions[0]
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 1)
            container.log_hub.emit(
                "INFO",
                "ai",
                f"Тест ИИ [{d.layer}] → {d.verdict} ({d.category}, {latency_ms} мс): {clean_txt[:70]}",
            )
            return {
                "verdict": d.verdict,
                "action": d.action,
                "category": d.category,
                "reason": d.reason,
                "layer": d.layer,
                "confidence": d.confidence,
                "latency_ms": latency_ms,
            }
        finally:
            if restore_patch:
                container.policy_store.update_policy(restore_patch)

    @app.get("/api/logs", dependencies=[auth_dep])
    def get_logs(limit: int = Query(200, ge=1, le=500), category: str | None = Query(default=None)) -> dict[str, Any]:
        entries = container.log_hub.list_entries(limit=limit, category=category)
        return {"entries": entries, "count": len(entries)}

    @app.delete("/api/logs", dependencies=[auth_dep])
    def clear_logs() -> dict[str, int]:
        return {"cleared": container.log_hub.clear()}

    @app.post("/api/app/shutdown", dependencies=[auth_dep])
    def shutdown_app() -> dict[str, bool]:
        container.log_hub.emit("INFO", "system", "Запрошено завершение ZeroNoise через UI")
        for cb in list(container.shutdown_callbacks):
            try:
                cb()
            except Exception:
                pass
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

    @app.get("/api/agent/messages", dependencies=[auth_dep])
    async def get_agent_messages(limit: int = Query(50, ge=1, le=200)) -> dict[str, Any]:
        msgs = await asyncio.to_thread(container.rule_store.list_chat_messages, limit)
        return {"messages": [m.to_dict() for m in msgs]}

    @app.post("/api/agent/chat", dependencies=[auth_dep])
    async def agent_chat(req: AgentChatRequestDTO) -> dict[str, Any]:
        try:
            return await container.agent_service.chat(req.message)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/agent/heartbeat", dependencies=[auth_dep])
    async def agent_heartbeat(force: bool = Query(True)) -> dict[str, Any]:
        return await container.agent_service.run_heartbeat(force=force)

    @app.get("/api/agent/memory", dependencies=[auth_dep])
    async def list_agent_memory() -> dict[str, Any]:
        names = await asyncio.to_thread(container.agent_memory.list_files)
        files = {name: await asyncio.to_thread(container.agent_memory.read_file, name) for name in names}
        max_tok = container.config_manager.get_budget().max_heartbeat_context_tokens
        token_stats = await asyncio.to_thread(container.agent_memory.context_token_stats, max_tok)
        return {"files": files, "token_stats": token_stats}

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

    @app.get("/api/audit/false-positives", dependencies=[auth_dep])
    async def get_false_positives(
        limit: int = Query(150, ge=1, le=300),
        min_risk: float = Query(0.25, ge=0.0, le=1.0),
        include_resolved: bool = Query(False),
    ) -> dict[str, Any]:
        return await container.fp_audit_service.scan(
            limit=limit,
            min_risk=min_risk,
            include_resolved=include_resolved,
            use_ai=False,
            publish_event=False,
        )

    @app.post("/api/audit/false-positives/run", dependencies=[auth_dep])
    async def run_false_positives_audit(
        req: FalsePositiveRunDTO = Body(default_factory=FalsePositiveRunDTO),
    ) -> dict[str, Any]:
        return await container.fp_audit_service.scan(
            limit=max(1, min(300, req.limit)),
            min_risk=max(0.0, min(1.0, req.min_risk)),
            include_resolved=req.include_resolved,
            use_ai=req.use_ai,
        )

    @app.post("/api/audit/false-positives/resolve", dependencies=[auth_dep])
    async def resolve_false_positive(req: FalsePositiveResolveDTO) -> dict[str, Any]:
        try:
            return await container.fp_audit_service.resolve(
                event_id=req.event_id,
                resolution=req.resolution,
                rule_id=req.rule_id,
                extra_event_ids=req.extra_event_ids,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.put("/api/agent/memory/{name}", dependencies=[auth_dep])
    async def update_agent_memory(name: str, req: AgentMemoryUpdateDTO) -> dict[str, Any]:
        try:
            await asyncio.to_thread(container.agent_memory.write_file, name, req.content)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"name": name, "saved": True}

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
            "is_admin": is_windows_admin(),
            "inprocess_available": is_mitmproxy_inprocess_available(),
            "mitmdump_found": find_mitmdump_executable() is not None,
            "target_browsers": net_cfg.target_browser_processes,
            "ca": ca_status,
            "network_worker_online": net_online,
            "controller": ctrl_status,
            "vpn_adapters": vpn_adapters,
            "upstream_proxy": ctrl_status.get("upstream_proxy", ""),
        }

    @app.post("/api/network/start", dependencies=[auth_dep])
    async def start_network_interceptor() -> dict[str, Any]:
        return await asyncio.to_thread(container.network_controller.start, auto_install_ca=True)

    @app.post("/api/network/stop", dependencies=[auth_dep])
    async def stop_network_interceptor() -> dict[str, Any]:
        return await asyncio.to_thread(container.network_controller.stop)

    @app.post("/api/network/ca/install", dependencies=[auth_dep])
    async def install_network_ca() -> dict[str, Any]:
        res = await asyncio.to_thread(container.network_controller.ca_manager.install)
        if res.get("installed"):
            container.log_hub.emit("INFO", "network", "HTTPS-сертификат ZeroNoise установлен в CurrentUser\\Root")
        return res

    @app.post("/api/network/ca/remove", dependencies=[auth_dep])
    async def remove_network_ca() -> dict[str, Any]:
        res = await asyncio.to_thread(container.network_controller.ca_manager.remove)
        if res.get("removed"):
            container.log_hub.emit("INFO", "network", "HTTPS-сертификат ZeroNoise удалён из CurrentUser\\Root")
        return res

    @app.post("/api/network/start-uac", dependencies=[auth_dep])
    async def start_network_uac() -> dict[str, Any]:
        return await asyncio.to_thread(launch_elevated_network_worker)

    @app.post("/mcp", dependencies=[auth_dep])
    async def mcp_endpoint(payload: dict[str, Any] = Body(...)) -> dict[str, Any]:
        resp = await container.mcp_server.handle_jsonrpc(payload)
        return resp if resp is not None else {"jsonrpc": "2.0", "ok": True}

    @app.get("/mcp/info", dependencies=[auth_dep])
    def mcp_info() -> dict[str, Any]:
        rt = container.config_manager.get_runtime()
        return {
            "http_endpoint": f"http://{rt.host}:{rt.port}/mcp",
            "auth_header": "X-ZeroNoise-Token",
            "stdio_command": worker_command("--role", "mcp-stdio", prefer_console=True),
            "tools_count": len(container.mcp_server.list_tools()),
            "resources_count": len(container.mcp_server.list_resources()),
        }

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

    @app.get("/api/overlay/scene", dependencies=[auth_dep])
    def get_overlay_scene() -> dict[str, Any]:
        return container.scene_hub.snapshot().to_dict()

    @app.post("/api/overlay/objects", dependencies=[auth_dep])
    def add_overlay_object(payload: OverlayObjectCreateDTO) -> dict[str, Any]:
        return container.scene_hub.upsert(payload.to_domain()).to_dict()

    @app.delete("/api/overlay/objects/{obj_id}", dependencies=[auth_dep])
    def delete_overlay_object(obj_id: str) -> dict[str, str]:
        if not container.scene_hub.remove(obj_id):
            raise HTTPException(status_code=404, detail="Overlay object not found")
        return {"deleted": obj_id}

    @app.delete("/api/overlay/hwnd/{target_hwnd}", dependencies=[auth_dep])
    def delete_overlay_by_hwnd(target_hwnd: int) -> dict[str, int]:
        removed = container.scene_hub.remove_by_hwnd(target_hwnd)
        return {"target_hwnd": target_hwnd, "removed": removed}

    @app.post("/api/overlay/clear", dependencies=[auth_dep])
    def clear_overlay() -> dict[str, int]:
        return {"cleared": container.scene_hub.clear()}

    @app.websocket("/ws/scene")
    async def scene_websocket(websocket: WebSocket, token: str = Query(default="")) -> None:
        if not token or not secrets.compare_digest(token, container.api_token):
            await websocket.close(code=1008)
            return
        await websocket.accept()
        queue = container.scene_hub.subscribe()
        try:
            await websocket.send_json(container.scene_hub.snapshot().to_dict())
            while True:
                snap_payload = await queue.get()
                await websocket.send_json(snap_payload)
        except WebSocketDisconnect:
            pass
        finally:
            container.scene_hub.unsubscribe(queue)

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
            init_snap = container.mcp_server._build_state_payload()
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
