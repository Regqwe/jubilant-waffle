"""Thread-safe SceneHubPort and unified CoreDataHub with topic-based WebSocket pub/sub."""

from __future__ import annotations

import asyncio
from collections import deque
import logging
from pathlib import Path
import threading
import time
from typing import Any, Callable
import uuid

from zeronoise.core.domain.models import (
    ActiveWindowContext,
    HubEvent,
    OverlayObject,
    OverlaySpec,
    SceneSnapshot,
    WorkerInfo,
)


class InMemorySceneHub:
    def __init__(self, *, on_change: Callable[[SceneSnapshot], None] | None = None) -> None:
        self._lock = threading.RLock()
        self._objects: dict[str, OverlayObject] = {}
        self._revision: int = 0
        self._subscribers: set[tuple[asyncio.AbstractEventLoop, asyncio.Queue[dict[str, Any]]]] = set()
        self._on_change = on_change

    def set_on_change(self, callback: Callable[[SceneSnapshot], None] | None) -> None:
        with self._lock:
            self._on_change = callback

    def _prune_locked(self) -> None:
        now = time.time()
        expired = [
            oid
            for oid, obj in self._objects.items()
            if obj.ttl_sec > 0.0 and (now - obj.created_at) >= obj.ttl_sec
        ]
        if expired:
            for oid in expired:
                self._objects.pop(oid, None)
            self._revision += 1

    def _snapshot_locked(self) -> SceneSnapshot:
        self._prune_locked()
        return SceneSnapshot(
            revision=self._revision,
            count=len(self._objects),
            objects=list(self._objects.values()),
        )

    def snapshot(self) -> SceneSnapshot:
        with self._lock:
            return self._snapshot_locked()

    def _broadcast_locked(self, snap: SceneSnapshot) -> None:
        payload = snap.to_dict()
        for loop, queue in list(self._subscribers):
            if loop.is_closed():
                self._subscribers.discard((loop, queue))
                continue
            try:
                loop.call_soon_threadsafe(self._enqueue_latest, queue, payload)
            except RuntimeError:
                self._subscribers.discard((loop, queue))
        if self._on_change is not None:
            try:
                self._on_change(snap)
            except Exception:
                pass

    @staticmethod
    def _enqueue_latest(queue: asyncio.Queue[dict[str, Any]], payload: dict[str, Any]) -> None:
        if queue.full():
            try:
                queue.get_nowait()
            except asyncio.QueueEmpty:
                pass
        try:
            queue.put_nowait(payload)
        except asyncio.QueueFull:
            pass

    def subscribe(self) -> asyncio.Queue[dict[str, Any]]:
        loop = asyncio.get_running_loop()
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=16)
        with self._lock:
            self._subscribers.add((loop, queue))
        return queue

    def unsubscribe(self, queue: asyncio.Queue[dict[str, Any]]) -> None:
        with self._lock:
            self._subscribers = {(lp, q) for lp, q in self._subscribers if q is not queue}

    def upsert(self, spec: OverlaySpec) -> OverlayObject:
        with self._lock:
            self._prune_locked()
            oid = spec.id or uuid.uuid4().hex[:12]
            obj = OverlayObject(
                id=oid,
                kind=spec.kind,
                target_hwnd=int(spec.target_hwnd),
                x=int(spec.x),
                y=int(spec.y),
                w=max(24, int(spec.w)),
                h=max(20, int(spec.h)),
                title=spec.title[:120],
                body=spec.body[:300],
                color=spec.color,
                accent=spec.accent,
                opacity=max(0.15, min(1.0, float(spec.opacity))),
                click_through=bool(spec.click_through),
                ttl_sec=max(0.0, float(spec.ttl_sec)),
            )
            self._objects[oid] = obj
            self._revision += 1
            self._broadcast_locked(self._snapshot_locked())
            return obj

    def remove(self, obj_id: str) -> bool:
        with self._lock:
            removed = self._objects.pop(obj_id, None) is not None
            if removed:
                self._revision += 1
                self._broadcast_locked(self._snapshot_locked())
            return removed

    def remove_by_hwnd(self, target_hwnd: int) -> int:
        with self._lock:
            to_del = [oid for oid, obj in self._objects.items() if obj.target_hwnd == target_hwnd]
            if not to_del:
                return 0
            for oid in to_del:
                self._objects.pop(oid, None)
            self._revision += 1
            self._broadcast_locked(self._snapshot_locked())
            return len(to_del)

    def clear(self) -> int:
        with self._lock:
            count = len(self._objects)
            self._objects.clear()
            self._revision += 1
            self._broadcast_locked(self._snapshot_locked())
            return count


class CoreDataHub:
    """Central thread-safe worker registry, active-window tracker, and topic pub/sub bus."""

    def __init__(self, *, stale_after_sec: float = 45.0) -> None:
        self._lock = threading.RLock()
        self._stale_after_sec = stale_after_sec
        self._workers: dict[str, WorkerInfo] = {}
        self._active_window: ActiveWindowContext | None = None
        self._recent_events: deque[dict[str, Any]] = deque(maxlen=200)
        self._subscribers: dict[
            asyncio.Queue[dict[str, Any]],
            tuple[asyncio.AbstractEventLoop, frozenset[str]],
        ] = {}
        self._publish_observers: list[Callable[[HubEvent], None]] = []

    def add_publish_observer(self, callback: Callable[[HubEvent], None]) -> None:
        with self._lock:
            self._publish_observers.append(callback)

    @staticmethod
    def _enqueue_drop_oldest(queue: asyncio.Queue[dict[str, Any]], payload: dict[str, Any]) -> None:
        if queue.full():
            try:
                queue.get_nowait()
            except asyncio.QueueEmpty:
                pass
        try:
            queue.put_nowait(payload)
        except asyncio.QueueFull:
            pass

    def _publish_locked(self, event: HubEvent) -> None:
        payload = event.to_dict()
        self._recent_events.append(payload)
        for queue, (loop, topics) in list(self._subscribers.items()):
            if loop.is_closed():
                self._subscribers.pop(queue, None)
                continue
            if "*" not in topics and event.topic not in topics:
                continue
            try:
                loop.call_soon_threadsafe(self._enqueue_drop_oldest, queue, payload)
            except RuntimeError:
                self._subscribers.pop(queue, None)

    def publish(self, event: HubEvent) -> None:
        with self._lock:
            self._publish_locked(event)
            observers = list(self._publish_observers)
        for obs in observers:
            try:
                obs(event)
            except Exception:
                pass

    def register_worker(
        self,
        *,
        worker_id: str,
        role: str,
        pid: int = 0,
        metrics: dict[str, Any] | None = None,
    ) -> WorkerInfo:
        now = time.time()
        info = WorkerInfo(
            worker_id=worker_id,
            role=role,
            status="online",
            pid=int(pid),
            last_seen=now,
            metrics=dict(metrics or {}),
            last_error="",
        )
        with self._lock:
            self._workers[worker_id] = info
            self._publish_locked(
                HubEvent(type="worker.registered", topic="workers", source=worker_id, payload=info.to_dict())
            )
        return info

    def heartbeat_worker(
        self,
        *,
        worker_id: str,
        role: str = "",
        pid: int = 0,
        metrics: dict[str, Any] | None = None,
        last_error: str = "",
    ) -> WorkerInfo:
        now = time.time()
        with self._lock:
            prev = self._workers.get(worker_id)
            info = WorkerInfo(
                worker_id=worker_id,
                role=role or (prev.role if prev else "worker"),
                status="online",
                pid=int(pid) if pid else (prev.pid if prev else 0),
                last_seen=now,
                metrics=dict(metrics) if metrics is not None else (dict(prev.metrics) if prev else {}),
                last_error=last_error,
            )
            self._workers[worker_id] = info
            self._publish_locked(
                HubEvent(type="worker.heartbeat", topic="workers", source=worker_id, payload=info.to_dict())
            )
            return info

    def unregister_worker(self, worker_id: str) -> bool:
        with self._lock:
            removed = self._workers.pop(worker_id, None)
            if removed is not None:
                self._publish_locked(
                    HubEvent(
                        type="worker.offline",
                        topic="workers",
                        source=worker_id,
                        payload={"worker_id": worker_id},
                    )
                )
                return True
            return False

    def list_workers(self) -> list[WorkerInfo]:
        now = time.time()
        with self._lock:
            out: list[WorkerInfo] = []
            for w in self._workers.values():
                status = w.status if (now - w.last_seen) <= self._stale_after_sec else "stale"
                out.append(
                    WorkerInfo(
                        worker_id=w.worker_id,
                        role=w.role,
                        status=status,
                        pid=w.pid,
                        last_seen=w.last_seen,
                        metrics=w.metrics,
                        last_error=w.last_error,
                    )
                )
            return out

    def update_active_window(self, ctx: ActiveWindowContext) -> ActiveWindowContext:
        with self._lock:
            self._active_window = ctx
            self._publish_locked(
                HubEvent(
                    type="window.changed",
                    topic="window",
                    source="windows_sensors",
                    payload=ctx.to_dict(),
                )
            )
            return ctx

    def get_active_window(self) -> ActiveWindowContext | None:
        with self._lock:
            return self._active_window

    def state_snapshot(self, extra: dict[str, Any] | None = None) -> dict[str, Any]:
        with self._lock:
            snap: dict[str, Any] = {
                "workers": [w.to_dict() for w in self.list_workers()],
                "active_window": self._active_window.to_dict() if self._active_window else None,
                "recent_hub_events": list(self._recent_events)[-40:],
            }
            if extra:
                snap.update(extra)
            return snap

    def subscribe(self, topics: set[str] | None = None) -> asyncio.Queue[dict[str, Any]]:
        loop = asyncio.get_running_loop()
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=64)
        topic_set = frozenset(t.strip() for t in (topics or {"*"}) if t and t.strip()) or frozenset({"*"})
        with self._lock:
            self._subscribers[queue] = (loop, topic_set)
        return queue

    def unsubscribe(self, queue: asyncio.Queue[dict[str, Any]]) -> None:
        with self._lock:
            self._subscribers.pop(queue, None)


class LiveLogHub:
    """Thread-safe ring-buffer log stream bridged to CoreDataHub (/ws/hub) and rotating disk log."""

    _MAX_FILE_BYTES = 2 * 1024 * 1024

    def __init__(self, *, data_hub: CoreDataHub, file_path: Path | None = None, maxlen: int = 500) -> None:
        self.data_hub = data_hub
        self.file_path = Path(file_path) if file_path is not None else None
        self._lock = threading.RLock()
        self._seq = 0
        self._entries: deque[dict[str, Any]] = deque(maxlen=max(50, int(maxlen)))

    def emit(
        self,
        level: str,
        category: str,
        message: str,
        *,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        clean_level = str(level or "INFO").strip().upper()[:12]
        clean_cat = str(category or "system").strip().lower()[:24]
        clean_msg = str(message or "").strip()[:800]
        now = time.time()
        with self._lock:
            self._seq += 1
            entry: dict[str, Any] = {
                "id": self._seq,
                "ts": now,
                "level": clean_level,
                "category": clean_cat,
                "message": clean_msg,
                "details": dict(details or {}),
            }
            self._entries.append(entry)
            if self.file_path is not None:
                self._append_file_locked(now, clean_level, clean_cat, clean_msg)

        self.data_hub.publish(
            HubEvent(
                type="log.entry",
                topic="logs",
                source=clean_cat,
                payload=entry,
            )
        )
        return entry

    def _append_file_locked(self, ts: float, level: str, category: str, message: str) -> None:
        assert self.file_path is not None
        try:
            self.file_path.parent.mkdir(parents=True, exist_ok=True)
            if self.file_path.exists() and self.file_path.stat().st_size > self._MAX_FILE_BYTES:
                bak = self.file_path.with_suffix(".log.1")
                if bak.exists():
                    bak.unlink(missing_ok=True)
                self.file_path.replace(bak)
            stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))
            with self.file_path.open("a", encoding="utf-8") as fh:
                fh.write(f"{stamp} [{level}] ({category}) {message}\n")
        except Exception:
            pass

    def list_entries(self, *, limit: int = 200, category: str | None = None) -> list[dict[str, Any]]:
        cat = (category or "").strip().lower()
        with self._lock:
            rows = list(self._entries)
        if cat:
            rows = [r for r in rows if r.get("category") == cat]
        return rows[-max(1, min(500, int(limit))) :]

    def clear(self) -> int:
        with self._lock:
            count = len(self._entries)
            self._entries.clear()
        return count


class _HubPythonLogHandler(logging.Handler):
    def __init__(self, log_hub: LiveLogHub) -> None:
        super().__init__(level=logging.WARNING)
        self._log_hub = log_hub
        self._in_emit = False

    def emit(self, record: logging.LogRecord) -> None:
        if self._in_emit:
            return
        try:
            self._in_emit = True
            msg = self.format(record) if self.formatter else record.getMessage()
            lvl = "ERROR" if record.levelno >= logging.ERROR else "WARN"
            self._log_hub.emit(lvl, "system", f"{record.name}: {msg}")
        except Exception:
            pass
        finally:
            self._in_emit = False


def attach_python_log_handler(log_hub: LiveLogHub) -> None:
    logger = logging.getLogger("zeronoise")
    for h in logger.handlers:
        if isinstance(h, _HubPythonLogHandler):
            return
    logger.addHandler(_HubPythonLogHandler(log_hub))


def attach_hub_event_log_bridge(data_hub: CoreDataHub, log_hub: LiveLogHub) -> None:
    """Mirrors key CoreDataHub domain events into LiveLogHub without loops."""

    def _observer(ev: HubEvent) -> None:
        t = ev.type
        p = ev.payload if isinstance(ev.payload, dict) else {}
        if t in {"log.entry", "worker.heartbeat", "hub.snapshot"}:
            return
        if t == "decision.blocked":
            dom = str(p.get("app_or_domain") or p.get("source") or "элемент")
            title = str(p.get("title") or p.get("reason") or "")[:90]
            layer = str(p.get("engine_layer") or p.get("layer") or "L0")
            log_hub.emit("BLOCK", "filter", f"[{layer}] {dom}: {title}")
        elif t == "rules.updated":
            cnt = len(p.get("window_region_rules") or [])
            log_hub.emit("INFO", "filter", f"Правила фильтрации обновлены (областей окна: {cnt})")
        elif t == "policy.updated":
            mode = p.get("mode", "")
            cens = p.get("censorship_mode", "")
            log_hub.emit("INFO", "filter", f"Политика обновлена: режим={mode}, цензура={cens}")
        elif t == "inspector.sample_added":
            proc = str(p.get("process_name") or "окно")
            uia_name = str(p.get("uia_name") or p.get("uia_control_type") or "область")[:60]
            log_hub.emit("INFO", "inspector", f"Выбран блок: {proc} -> {uia_name}")
        elif t == "budget.exhausted":
            log_hub.emit("WARN", "ai", "Дневной лимит Budget Guard достигнут — включён режим L0 LOCAL ONLY")
        elif t == "worker.registered":
            wid = str(p.get("worker_id") or ev.source)
            role = str(p.get("role") or "worker")
            log_hub.emit("INFO", "system", f"Модуль запущен: {wid} ({role})")
        elif t == "worker.offline":
            wid = str(p.get("worker_id") or ev.source)
            log_hub.emit("INFO", "system", f"Модуль остановлен: {wid}")

    data_hub.add_publish_observer(_observer)
