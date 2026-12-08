"""In-memory Core client replacing localhost HTTP/WS traffic when running workers inside ZeroNoise.exe."""

from __future__ import annotations

import asyncio
from collections.abc import Coroutine
import os
import threading
import time
from typing import Any, Callable, TypeVar

from zeronoise.adapters.http.schemas import (
    ActiveWindowDTO,
    AgentConfigPatchDTO,
    ClassifyRequestDTO,
    DecisionDTO,
    InspectionSampleCreateDTO,
    PolicyPatchDTO,
    TimerActionDTO,
    TimerConfigPatchDTO,
    WorkerRegisterDTO,
)
from zeronoise.core.domain.models import ActiveWindowContext, BBox, HubEvent

_T = TypeVar("_T")


class InProcessCoreClient:
    """Drop-in replacement for CoreWorkerClient backed directly by AppContainer in memory."""

    def __init__(
        self,
        container: Any,
        *,
        worker_id: str,
        role: str,
        topics: list[str] | None = None,
    ) -> None:
        self.container = container
        self.cfg_mgr = container.config_manager
        self.api_token = container.api_token
        rt = self.cfg_mgr.get_runtime()
        self.base_http = f"http://{rt.host}:{rt.port}"
        self.base_ws = f"ws://{rt.host}:{rt.port}"
        self.worker_id = worker_id
        self.role = role
        self.topics = list(topics or ["*"])

        self._loop_lock = threading.Lock()
        self._fallback_loop: asyncio.AbstractEventLoop | None = None
        self._fallback_thread: threading.Thread | None = None

    def _ensure_fallback_loop(self) -> asyncio.AbstractEventLoop:
        with self._loop_lock:
            if self._fallback_loop is not None and self._fallback_loop.is_running():
                return self._fallback_loop
            ready = threading.Event()
            holder: dict[str, asyncio.AbstractEventLoop] = {}

            def _runner() -> None:
                loop = asyncio.new_event_loop()
                asyncio.set_event_loop(loop)
                holder["loop"] = loop
                ready.set()
                try:
                    loop.run_forever()
                finally:
                    loop.close()

            t = threading.Thread(target=_runner, name=f"InProcLoop_{self.worker_id}", daemon=True)
            t.start()
            ready.wait(timeout=2.0)
            self._fallback_thread = t
            self._fallback_loop = holder["loop"]
            return self._fallback_loop

    def _run_coro(self, coro: Coroutine[Any, Any, _T], timeout: float = 30.0) -> _T:
        loop = getattr(self.container, "event_loop", None)
        if loop is None or not loop.is_running():
            loop = self._ensure_fallback_loop()
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if running is loop:
            coro.close()
            raise RuntimeError("Cannot block synchronously on the active container event loop")
        return asyncio.run_coroutine_threadsafe(coro, loop).result(timeout=timeout)

    def close(self) -> None:
        with self._loop_lock:
            loop = self._fallback_loop
            thread = self._fallback_thread
            self._fallback_loop = None
            self._fallback_thread = None
        if loop is not None and loop.is_running():
            loop.call_soon_threadsafe(loop.stop)
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=1.5)

    def get(self, path: str) -> dict[str, Any]:
        if path == "/api/health":
            return {"status": "ok"}
        if path == "/api/hub/state":
            return dict(self.container.build_state_snapshot())
        if path == "/api/agent/config":
            return self.container.config_manager.get_agent().to_dict()
        if path == "/api/timer":
            return self.container.timer_service.snapshot().to_dict()
        raise ValueError(f"Unsupported in-process GET path: {path}")

    def post(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        if path == "/api/workers/register":
            req = WorkerRegisterDTO(**payload)
            info = self.container.data_hub.register_worker(
                worker_id=req.worker_id,
                role=req.role,
                pid=req.pid,
                metrics=req.metrics,
            )
            return info.to_dict()

        if path == "/api/workers/heartbeat":
            req = WorkerRegisterDTO(**payload)
            info = self.container.data_hub.heartbeat_worker(
                worker_id=req.worker_id,
                role=req.role,
                pid=req.pid,
                metrics=req.metrics,
                last_error=req.last_error,
            )
            return info.to_dict()

        if path == "/api/window/active":
            req = ActiveWindowDTO(**payload)
            box = BBox(x=req.bbox.x, y=req.bbox.y, w=req.bbox.w, h=req.bbox.h) if req.bbox else None
            ctx = self.container.data_hub.update_active_window(
                ActiveWindowContext(
                    hwnd=req.hwnd,
                    pid=req.pid,
                    process_name=req.process_name,
                    title=req.title,
                    bbox=box,
                )
            )
            return ctx.to_dict()

        if path == "/api/classify":
            req = ClassifyRequestDTO(**payload)
            domain_obs = [item.to_domain() for item in req.items]
            results = self._run_coro(
                self.container.orchestrator.classify_batch(
                    domain_obs,
                    fast_only=req.fast_only,
                    force_cloud=req.force_cloud,
                ),
                timeout=30.0,
            )
            return {"results": [DecisionDTO.from_domain(r).model_dump() for r in results]}

        if path == "/api/inspector/samples":
            req = InspectionSampleCreateDTO(**payload)
            sample = self.container.inspection_repo.add_sample(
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
            self.container.data_hub.publish(
                HubEvent(
                    type="inspector.sample_added",
                    topic="shell",
                    source="inspector",
                    payload=sample.to_dict(include_crop=False),
                )
            )
            return {"sample": sample.to_dict(include_crop=True)}

        if path == "/api/inspector/session/start":
            self.container.data_hub.publish(
                HubEvent(
                    type="inspector.start",
                    topic="shell",
                    source="inproc",
                    payload={"active": True},
                )
            )
            return {"started": True}

        if path == "/api/inspector/session/stop":
            self.container.data_hub.publish(
                HubEvent(
                    type="inspector.stopped",
                    topic="shell",
                    source="inspector",
                    payload={"active": False},
                )
            )
            return {"stopped": True}

        if path == "/api/network/start":
            return self.container.network_controller.start(auto_install_ca=True, allow_fallback=True)

        if path == "/api/network/stop":
            return self.container.network_controller.stop()

        if path == "/api/timer/action":
            req = TimerActionDTO(**payload)
            tsvc = self.container.timer_service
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

        raise ValueError(f"Unsupported in-process POST path: {path}")

    def put(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        if path == "/api/agent/config":
            req = AgentConfigPatchDTO(**payload)
            patch = req.model_dump(exclude_unset=True)
            updated = self.container.config_manager.update_agent(patch)
            res = updated.to_dict()
            self.container.data_hub.publish(
                HubEvent(type="agent.config_updated", topic="agent", source="inproc", payload=res)
            )
            return res
        if path == "/api/timer/config":
            req = TimerConfigPatchDTO(**payload)
            patch = req.model_dump(exclude_unset=True)
            return self.container.timer_service.configure(patch).to_dict()
        if path == "/api/policy":
            req = PolicyPatchDTO(**payload)
            patch = req.model_dump(exclude_unset=True)
            updated = self.container.policy_store.update_policy(patch)
            self.container.semantic_service.ensure_dim(
                self.container.model_router.effective_embed_dim(updated.active_profile().embed_dim)
            )
            self.container.network_controller.invalidate_policy_cache()
            self.container.cache_repo.clear()
            return updated.to_dict()
        raise ValueError(f"Unsupported in-process PUT path: {path}")

    def classify_fast(self, items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        if not items:
            return []
        res = self.post("/api/classify", {"items": items, "fast_only": True})
        return list(res.get("results") or [])

    def _handle_outgoing(self, msg: dict[str, Any]) -> None:
        mtype = str(msg.get("type", ""))
        payload = msg.get("payload") if isinstance(msg.get("payload"), dict) else {}
        if mtype == "heartbeat":
            self.container.data_hub.heartbeat_worker(
                worker_id=self.worker_id,
                role=self.role,
                pid=int(payload.get("pid") or os.getpid()),
                metrics=payload.get("metrics") if isinstance(payload.get("metrics"), dict) else None,
            )
        elif mtype == "window.changed":
            self.post("/api/window/active", payload)
        elif mtype in {"frame.toggle", "drawer.toggle"}:
            self.container.data_hub.publish(
                HubEvent(type=mtype, topic="shell", source=self.worker_id, payload=payload)
            )

    async def run_ws_loop(
        self,
        *,
        on_event: Callable[[dict[str, Any]], None],
        stop_event: threading.Event,
        outgoing_queue: asyncio.Queue[dict[str, Any]] | None = None,
    ) -> None:
        topic_set = {t.strip() for t in self.topics if t and t.strip()} or {"*"}
        queue = self.container.data_hub.subscribe(topic_set)
        self.container.data_hub.register_worker(
            worker_id=self.worker_id,
            role=self.role,
            pid=os.getpid(),
            metrics={"transport": "inproc"},
        )
        try:
            init_snap = self.container.build_state_snapshot()
            init_snap["scene"] = self.container.scene_hub.snapshot().to_dict()
            on_event({"type": "hub.snapshot", "topic": "hub", "payload": init_snap})

            last_hb = time.monotonic()
            while not stop_event.is_set():
                if outgoing_queue is not None:
                    while not outgoing_queue.empty():
                        self._handle_outgoing(outgoing_queue.get_nowait())
                now = time.monotonic()
                if (now - last_hb) >= 15.0:
                    last_hb = now
                    self.container.data_hub.heartbeat_worker(
                        worker_id=self.worker_id,
                        role=self.role,
                        pid=os.getpid(),
                    )
                try:
                    event_payload = await asyncio.wait_for(queue.get(), timeout=0.35)
                except asyncio.TimeoutError:
                    continue
                if isinstance(event_payload, dict):
                    on_event(event_payload)
        finally:
            self.container.data_hub.unsubscribe(queue)
            self.container.data_hub.unregister_worker(self.worker_id)
