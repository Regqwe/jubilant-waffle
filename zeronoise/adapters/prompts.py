"""YAML prompt store loading and rendering AI templates from config/prompts.yaml."""

from __future__ import annotations

from pathlib import Path
import re
import threading
from typing import Any

import yaml

from zeronoise.runtime_paths import resource_path


_PLACEHOLDER_RE = re.compile(r"\{([a-zA-Z_][a-zA-Z0-9_]*)\}")


def _render_template(template: str, variables: dict[str, Any]) -> str:
    """Replaces {identifier} placeholders while preserving literal JSON braces intact."""
    if not template or not variables:
        return template

    def _sub(match: re.Match[str]) -> str:
        name = match.group(1)
        if name in variables:
            val = variables[name]
            return "" if val is None else str(val)
        return match.group(0)

    return _PLACEHOLDER_RE.sub(_sub, template)


class YamlPromptStore:
    """Thread-safe YAML prompt loader with mtime hot-reload support."""

    def __init__(self, path: Path | None = None) -> None:
        self.path: Path = (path or resource_path("config", "prompts.yaml")).resolve()
        self._lock = threading.RLock()
        self._mtime_ns: int = -1
        self._data: dict[str, dict[str, str]] = {}
        self.reload()

    def reload(self) -> None:
        with self._lock:
            if not self.path.exists():
                raise FileNotFoundError(f"Prompts YAML not found: {self.path}")
            stat = self.path.stat()
            raw = yaml.safe_load(self.path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                raise ValueError(f"Invalid prompts YAML structure in {self.path}")
            parsed: dict[str, dict[str, str]] = {}
            for section, entries in raw.items():
                if not isinstance(entries, dict):
                    continue
                parsed[str(section)] = {
                    str(k): str(v).rstrip("\n") if isinstance(v, str) else str(v)
                    for k, v in entries.items()
                    if v is not None
                }
            self._data = parsed
            self._mtime_ns = stat.st_mtime_ns

    def _ensure_fresh(self) -> None:
        try:
            if self.path.exists() and self.path.stat().st_mtime_ns != self._mtime_ns:
                self.reload()
        except OSError:
            pass

    def get(self, section: str, key: str, default: str = "") -> str:
        with self._lock:
            self._ensure_fresh()
            return self._data.get(section, {}).get(key, default)

    def render(self, section: str, key: str, **kwargs: Any) -> str:
        tpl = self.get(section, key)
        if not tpl:
            raise KeyError(f"Prompt '{section}.{key}' not found in {self.path}")
        return _render_template(tpl, kwargs)

    def sections(self) -> list[str]:
        with self._lock:
            self._ensure_fresh()
            return sorted(self._data.keys())
