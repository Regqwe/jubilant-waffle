"""Application service for Focus & Automatic Break Timer wired to Core policy pause mode."""

from __future__ import annotations

import math
import threading
import time
from typing import Any, Callable

from zeronoise.core.domain.models import HubEvent
from zeronoise.core.domain.timer import TimerPhase, TimerSnapshot, format_mmss
from zeronoise.core.ports import ConfigControlPort, DataHubPort, PolicyStorePort


class FocusTimerService:
    """Manages Focus/Break countdowns and automatically pauses Core filtering during breaks."""

    def __init__(
        self,
        *,
        config_control: ConfigControlPort,
        policy_store: PolicyStorePort,
        data_hub: DataHubPort | None = None,
        on_mode_switched: Callable[[str, str], None] | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.config_control = config_control
        self.policy_store = policy_store
        self.data_hub = data_hub
        self.on_mode_switched = on_mode_switched
        self._clock = clock or time.monotonic
        self._lock = threading.RLock()

        cfg = self.config_control.get_timer()
        self._phase: TimerPhase = "idle"
        self._running: bool = False
        self._paused: bool = False
        self._total_sec: int = max(60, int(cfg.focus_minutes) * 60)
        self._remaining_sec: float = float(self._total_sec)
        self._last_tick_mono: float = self._clock()
        self._last_published_sec: int = -1
        self._completed_focus_sessions: int = 0
        self._pre_break_mode: str = "focus"
        self._auto_paused_core: bool = False

    def _apply_core_mode(self, target_mode: str, reason: str) -> None:
        clean_mode = target_mode if target_mode in {"focus", "balanced", "paused"} else "focus"
        try:
            current = self.policy_store.get_policy().mode
        except Exception:
            current = ""
        if current != clean_mode:
            self.policy_store.update_policy({"mode": clean_mode})
            if self.on_mode_switched is not None:
                try:
                    self.on_mode_switched(clean_mode, reason)
                except Exception:
                    pass

    def _snapshot_locked(self) -> TimerSnapshot:
        cfg = self.config_control.get_timer()
        total = max(1, int(self._total_sec))
        rem_int = max(0, min(total, int(math.ceil(self._remaining_sec)))) if self._running or self._paused else max(
            0, min(total, int(round(self._remaining_sec)))
        )
        progress = 0.0
        if self._phase != "idle" and total > 0:
            progress = max(0.0, min(1.0, (float(total) - float(self._remaining_sec)) / float(total)))
        return TimerSnapshot(
            phase=self._phase,
            running=self._running,
            paused=self._paused,
            remaining_sec=rem_int,
            total_sec=total,
            progress=progress,
            formatted=format_mmss(rem_int),
            focus_minutes=int(cfg.focus_minutes),
            break_minutes=int(cfg.break_minutes),
            auto_start_break=bool(cfg.auto_start_break),
            auto_start_focus=bool(cfg.auto_start_focus),
            pause_filtering_on_break=bool(cfg.pause_filtering_on_break),
            completed_focus_sessions=self._completed_focus_sessions,
            pre_break_mode=self._pre_break_mode,
        )

    def _publish(self, event_type: str, snap: TimerSnapshot, extra: dict[str, Any] | None = None) -> None:
        if self.data_hub is None:
            return
        payload = snap.to_dict()
        if extra:
            payload.update(extra)
        self.data_hub.publish(
            HubEvent(
                type=event_type,
                topic="timer",
                source="timer",
                payload=payload,
            )
        )

    def _enter_break_locked(self, minutes: int | None = None) -> list[tuple[str, str]]:
        cfg = self.config_control.get_timer()
        mode_actions: list[tuple[str, str]] = []
        try:
            cur_mode = self.policy_store.get_policy().mode
        except Exception:
            cur_mode = "focus"
        if cur_mode in {"focus", "balanced"}:
            self._pre_break_mode = cur_mode

        dur_sec = max(60, int(minutes if minutes is not None else cfg.break_minutes) * 60)
        self._phase = "break"
        self._running = True
        self._paused = False
        self._total_sec = dur_sec
        self._remaining_sec = float(dur_sec)
        self._last_tick_mono = self._clock()
        self._last_published_sec = -1

        if cfg.pause_filtering_on_break:
            self._auto_paused_core = True
            mode_actions.append(("paused", "Перерыв по таймеру — фильтрация на паузе"))
        return mode_actions

    def _enter_focus_locked(self, minutes: int | None = None) -> list[tuple[str, str]]:
        cfg = self.config_control.get_timer()
        mode_actions: list[tuple[str, str]] = []
        dur_sec = max(60, int(minutes if minutes is not None else cfg.focus_minutes) * 60)
        self._phase = "focus"
        self._running = True
        self._paused = False
        self._total_sec = dur_sec
        self._remaining_sec = float(dur_sec)
        self._last_tick_mono = self._clock()
        self._last_published_sec = -1

        target_mode = self._pre_break_mode if self._pre_break_mode in {"focus", "balanced"} else "focus"
        try:
            cur_mode = self.policy_store.get_policy().mode
        except Exception:
            cur_mode = "focus"
        if cur_mode == "paused" or self._auto_paused_core:
            self._auto_paused_core = False
            mode_actions.append((target_mode, f"Запущен фокус-таймер — режим «{target_mode}»"))
        return mode_actions

    def _enter_idle_locked(self) -> list[tuple[str, str]]:
        cfg = self.config_control.get_timer()
        mode_actions: list[tuple[str, str]] = []
        self._phase = "idle"
        self._running = False
        self._paused = False
        self._total_sec = max(60, int(cfg.focus_minutes) * 60)
        self._remaining_sec = float(self._total_sec)
        self._last_tick_mono = self._clock()
        self._last_published_sec = -1
        if self._auto_paused_core:
            self._auto_paused_core = False
            target_mode = self._pre_break_mode if self._pre_break_mode in {"focus", "balanced"} else "focus"
            mode_actions.append((target_mode, f"Перерыв завершён — возврат режима «{target_mode}»"))
        return mode_actions

    def _advance_locked(self) -> tuple[bool, list[tuple[str, str]]]:
        """Advances elapsed monotonic time; returns (phase_changed, pending_mode_switches)."""
        if not self._running or self._phase == "idle":
            return False, []
        now = self._clock()
        elapsed = max(0.0, now - self._last_tick_mono)
        self._last_tick_mono = now
        if elapsed <= 0.0:
            return False, []

        self._remaining_sec -= elapsed
        if self._remaining_sec > 0.0:
            return False, []

        cfg = self.config_control.get_timer()
        prev_phase = self._phase
        mode_actions: list[tuple[str, str]] = []

        # Handle overflow if clock jumped across phase boundary (up to 2 transitions cleanly)
        overflow = abs(self._remaining_sec)
        if prev_phase == "focus":
            self._completed_focus_sessions += 1
            if cfg.auto_start_break:
                mode_actions.extend(self._enter_break_locked())
                if overflow > 0.0 and overflow < self._total_sec:
                    self._remaining_sec = max(0.0, self._remaining_sec - overflow)
                elif overflow >= self._total_sec:
                    self._remaining_sec = 0.0
            else:
                mode_actions.extend(self._enter_idle_locked())
        elif prev_phase == "break":
            if cfg.auto_start_focus:
                mode_actions.extend(self._enter_focus_locked())
                if overflow > 0.0 and overflow < self._total_sec:
                    self._remaining_sec = max(0.0, self._remaining_sec - overflow)
            else:
                mode_actions.extend(self._enter_idle_locked())

        return (self._phase != prev_phase), mode_actions

    def snapshot(self) -> TimerSnapshot:
        mode_actions: list[tuple[str, str]] = []
        phase_changed = False
        with self._lock:
            phase_changed, mode_actions = self._advance_locked()
            snap = self._snapshot_locked()
        for target_mode, reason in mode_actions:
            self._apply_core_mode(target_mode, reason)
        if phase_changed:
            self._publish("timer.phase_changed", snap)
            self._publish("timer.updated", snap)
        return snap

    def tick(self) -> TimerSnapshot | None:
        with self._lock:
            was_running = self._running
            phase_changed, mode_actions = self._advance_locked()
            snap = self._snapshot_locked()
            sec_changed = was_running and (snap.remaining_sec != self._last_published_sec)
            if sec_changed or phase_changed:
                self._last_published_sec = snap.remaining_sec

        for target_mode, reason in mode_actions:
            self._apply_core_mode(target_mode, reason)

        if phase_changed:
            self._publish("timer.phase_changed", snap)
            self._publish("timer.updated", snap)
            return snap
        if sec_changed:
            self._publish("timer.updated", snap)
            return snap
        return None

    def configure(self, patch: dict[str, Any]) -> TimerSnapshot:
        self.config_control.update_timer(patch)
        with self._lock:
            cfg = self.config_control.get_timer()
            if self._phase == "idle":
                self._total_sec = max(60, int(cfg.focus_minutes) * 60)
                self._remaining_sec = float(self._total_sec)
            snap = self._snapshot_locked()
            self._last_published_sec = snap.remaining_sec
        self._publish("timer.updated", snap)
        return snap

    def start_focus(self, minutes: int | None = None) -> TimerSnapshot:
        with self._lock:
            prev_phase = self._phase
            mode_actions = self._enter_focus_locked(minutes)
            snap = self._snapshot_locked()
            self._last_published_sec = snap.remaining_sec
        for target_mode, reason in mode_actions:
            self._apply_core_mode(target_mode, reason)
        if prev_phase != "focus":
            self._publish("timer.phase_changed", snap)
        self._publish("timer.updated", snap)
        return snap

    def start_break(self, minutes: int | None = None) -> TimerSnapshot:
        with self._lock:
            prev_phase = self._phase
            mode_actions = self._enter_break_locked(minutes)
            snap = self._snapshot_locked()
            self._last_published_sec = snap.remaining_sec
        for target_mode, reason in mode_actions:
            self._apply_core_mode(target_mode, reason)
        if prev_phase != "break":
            self._publish("timer.phase_changed", snap)
        self._publish("timer.updated", snap)
        return snap

    def pause(self) -> TimerSnapshot:
        with self._lock:
            phase_changed, mode_actions = self._advance_locked()
            if self._running and self._phase != "idle":
                self._running = False
                self._paused = True
            snap = self._snapshot_locked()
            self._last_published_sec = snap.remaining_sec
        for target_mode, reason in mode_actions:
            self._apply_core_mode(target_mode, reason)
        if phase_changed:
            self._publish("timer.phase_changed", snap)
        self._publish("timer.updated", snap)
        return snap

    def resume(self) -> TimerSnapshot:
        with self._lock:
            if self._paused and self._phase != "idle":
                self._running = True
                self._paused = False
                self._last_tick_mono = self._clock()
            snap = self._snapshot_locked()
            self._last_published_sec = snap.remaining_sec
        self._publish("timer.updated", snap)
        return snap

    def skip(self) -> TimerSnapshot:
        with self._lock:
            cur_phase = self._phase
            cfg = self.config_control.get_timer()
            if cur_phase == "focus":
                mode_actions = self._enter_break_locked()
            elif cur_phase == "break":
                mode_actions = self._enter_focus_locked() if cfg.auto_start_focus else self._enter_idle_locked()
            else:
                mode_actions = self._enter_focus_locked()
            snap = self._snapshot_locked()
            self._last_published_sec = snap.remaining_sec
        for target_mode, reason in mode_actions:
            self._apply_core_mode(target_mode, reason)
        self._publish("timer.phase_changed", snap)
        self._publish("timer.updated", snap)
        return snap

    def stop(self) -> TimerSnapshot:
        with self._lock:
            prev_phase = self._phase
            mode_actions = self._enter_idle_locked()
            snap = self._snapshot_locked()
            self._last_published_sec = snap.remaining_sec
        for target_mode, reason in mode_actions:
            self._apply_core_mode(target_mode, reason)
        if prev_phase != "idle":
            self._publish("timer.phase_changed", snap)
        self._publish("timer.updated", snap)
        return snap
