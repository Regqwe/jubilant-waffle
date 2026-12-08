"""Pure domain models for Focus & Automatic Break Timer."""

from __future__ import annotations

from dataclasses import dataclass, field
import time
from typing import Any, Literal

TimerPhase = Literal["idle", "focus", "break"]


def format_mmss(seconds: int) -> str:
    """Formats seconds as MM:SS (supports durations >= 60 minutes cleanly)."""
    sec = max(0, int(seconds))
    mins, rem = divmod(sec, 60)
    return f"{mins:02d}:{rem:02d}"


@dataclass(frozen=True)
class TimerSnapshot:
    phase: TimerPhase
    running: bool
    paused: bool
    remaining_sec: int
    total_sec: int
    progress: float
    formatted: str
    focus_minutes: int
    break_minutes: int
    auto_start_break: bool
    auto_start_focus: bool
    pause_filtering_on_break: bool
    completed_focus_sessions: int = 0
    pre_break_mode: str = "focus"
    updated_at: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return {
            "phase": self.phase,
            "running": bool(self.running),
            "paused": bool(self.paused),
            "remaining_sec": int(self.remaining_sec),
            "total_sec": int(self.total_sec),
            "progress": round(float(self.progress), 4),
            "formatted": self.formatted,
            "focus_minutes": int(self.focus_minutes),
            "break_minutes": int(self.break_minutes),
            "auto_start_break": bool(self.auto_start_break),
            "auto_start_focus": bool(self.auto_start_focus),
            "pause_filtering_on_break": bool(self.pause_filtering_on_break),
            "completed_focus_sessions": int(self.completed_focus_sessions),
            "pre_break_mode": self.pre_break_mode,
            "updated_at": float(self.updated_at),
        }
