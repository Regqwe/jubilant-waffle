"""OpenClaw-style inspectable markdown memory (SOUL.md, USER.md, MEMORY.md, daily logs)."""

from __future__ import annotations

from datetime import datetime
import os
from pathlib import Path
import threading
from typing import Any

from zeronoise.core.domain.audit import estimate_tokens_conservative


_ALLOWED_FILES = frozenset({"SOUL.md", "USER.md", "MEMORY.md"})

_DEFAULT_TEMPLATES = {
    "SOUL.md": "",
    "USER.md": "",
    "MEMORY.md": "",
}


class MarkdownAgentMemory:
    """Thread-safe file-backed OpenClaw memory store outside the code tree."""

    def __init__(self, root_dir: Path) -> None:
        self.root_dir = Path(root_dir)
        self.daily_dir = self.root_dir / "daily"
        self._lock = threading.RLock()

    def ensure_initialized(self) -> None:
        with self._lock:
            self.root_dir.mkdir(parents=True, exist_ok=True)
            self.daily_dir.mkdir(parents=True, exist_ok=True)
            for name, content in _DEFAULT_TEMPLATES.items():
                target = self.root_dir / name
                if not target.exists():
                    target.write_text(content, encoding="utf-8")

    def list_files(self) -> list[str]:
        self.ensure_initialized()
        return sorted(_ALLOWED_FILES)

    def _resolve_allowed(self, name: str) -> Path:
        clean = (name or "").strip()
        if clean not in _ALLOWED_FILES:
            raise ValueError(f"Unsupported agent memory file: {name!r}")
        target = (self.root_dir / clean).resolve()
        if target.parent != self.root_dir.resolve():
            raise ValueError(f"Invalid agent memory path: {name!r}")
        return target

    def read_file(self, name: str) -> str:
        self.ensure_initialized()
        with self._lock:
            target = self._resolve_allowed(name)
            return target.read_text(encoding="utf-8")

    def write_file(self, name: str, content: str) -> None:
        self.ensure_initialized()
        with self._lock:
            target = self._resolve_allowed(name)
            tmp = target.with_name(f"{target.name}.{os.getpid()}.tmp")
            tmp.write_text(str(content), encoding="utf-8")
            os.replace(tmp, target)

    def append_daily_log(self, line: str) -> None:
        clean = (line or "").strip()
        if not clean:
            return
        self.ensure_initialized()
        with self._lock:
            now = datetime.now()
            day_file = self.daily_dir / f"{now.strftime('%Y-%m-%d')}.md"
            prefix = f"# Log {now.strftime('%Y-%m-%d')}\n\n" if not day_file.exists() else ""
            with day_file.open("a", encoding="utf-8") as fh:
                fh.write(f"{prefix}- [{now.strftime('%H:%M:%S')}] {clean}\n")

    def _truncate_to_token_budget(self, text: str, max_tokens: int) -> str:
        clean = (text or "").strip()
        if not clean or max_tokens <= 0:
            return ""
        if estimate_tokens_conservative(clean) <= max_tokens:
            return clean
        # Binary search prefix length respecting UTF-8 conservative token budget
        lo, hi = 0, len(clean)
        best = ""
        while lo <= hi:
            mid = (lo + hi) // 2
            cand = clean[:mid].rstrip()
            if estimate_tokens_conservative(cand) <= max_tokens:
                best = cand
                lo = mid + 1
            else:
                hi = mid - 1
        return best

    def build_system_context(self, max_tokens: int = 2000) -> str:
        """Builds a strictly token-capped stateless Heartbeat/Agent context (<= max_tokens, Trap 3 guard)."""
        self.ensure_initialized()
        cap = max(256, int(max_tokens))
        quotas = (
            ("SOUL.md", max(80, int(cap * 0.22))),
            ("USER.md", max(100, int(cap * 0.28))),
            ("MEMORY.md", max(120, cap - int(cap * 0.22) - int(cap * 0.28) - 24)),
        )
        sections: list[str] = []
        for fname, tok_limit in quotas:
            raw = self.read_file(fname).strip()
            trimmed = self._truncate_to_token_budget(raw, tok_limit)
            if trimmed:
                sections.append(f"## {fname}\n{trimmed}")
        combined = "\n\n".join(sections)
        if estimate_tokens_conservative(combined) > cap:
            combined = self._truncate_to_token_budget(combined, cap)
        return combined

    def context_token_stats(self, max_tokens: int = 2000) -> dict[str, Any]:
        ctx = self.build_system_context(max_tokens=max_tokens)
        return {
            "max_tokens": int(max_tokens),
            "used_tokens": estimate_tokens_conservative(ctx),
            "per_file_tokens": {
                fname: estimate_tokens_conservative(self.read_file(fname))
                for fname in ("SOUL.md", "USER.md", "MEMORY.md")
            },
        }
