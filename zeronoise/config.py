"""Unified configuration manager (config/defaults.json -> data/config.json -> .env overrides)."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import threading
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from zeronoise.core.domain.models import normalize_domain
from zeronoise.runtime_paths import bundle_root, resource_path


BASE_DIR = bundle_root()
_LOCAL_APPDATA = os.environ.get("LOCALAPPDATA", "").strip()
DEFAULT_DATA_DIR = Path(_LOCAL_APPDATA) / "ZeroNoise" if _LOCAL_APPDATA else BASE_DIR / "data"
DEFAULT_CONFIG_DIR = resource_path("config")
DEFAULT_CONFIG_FILE = DEFAULT_CONFIG_DIR / "defaults.json"

ModeType = Literal["focus", "balanced", "paused"]
CensorshipMode = Literal["off", "soft_blur", "strict_hide", "focus_full"]
AgentMode = Literal["sleep", "assist", "active"]
NotificationMode = Literal["off", "reactive", "quiet_gateway"]
ShellTheme = Literal["newyear_glass", "minimal_glass", "off"]
PetWidgetMode = Literal["pet", "timer"]
ThinkingLevel = Literal["MINIMAL", "LOW", "MEDIUM", "HIGH"]


def _clean_list(values: list[str]) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for item in values:
        text = str(item or "").strip()
        if text and text.lower() not in seen:
            seen.add(text.lower())
            out.append(text)
    return out


def _host_matches(host: str, entry: str) -> bool:
    h = normalize_domain(host)
    e = normalize_domain(entry)
    if not h or not e:
        return False
    return h == e or h.endswith(f".{e}")


def _is_loopback_or_ip(host: str) -> bool:
    raw = (host or "").strip().lower().strip("[]")
    if not raw:
        return False
    if raw == "localhost":
        return True
    try:
        ipaddress.ip_address(raw)
        return True
    except ValueError:
        return False


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged: dict[str, Any] = dict(base)
    for key, val in override.items():
        if isinstance(val, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], val)
        elif val is not None:
            merged[key] = val
    return merged


class RuntimeConfig(BaseModel):
    host: str
    port: int = Field(ge=1, le=65535)
    openai_base_url: str
    allowed_extension_ids: list[str]

    @field_validator("allowed_extension_ids", mode="before")
    @classmethod
    def _parse_ext_ids(cls, value: Any) -> list[str]:
        if isinstance(value, str):
            return _clean_list([x for x in value.split(",")])
        if isinstance(value, list):
            return _clean_list([str(x) for x in value])
        raise ValueError("allowed_extension_ids must be a list or comma-separated string")

    def allowed_ext_origins(self) -> set[str]:
        return {f"chrome-extension://{ext_id}" for ext_id in self.allowed_extension_ids if ext_id}


class SemanticThresholds(BaseModel):
    semantic_cache: float = Field(ge=0.0, le=1.0)
    semantic_block: float = Field(ge=0.0, le=1.0)
    semantic_allow: float = Field(ge=0.0, le=1.0)
    semantic_min_confidence: float = Field(ge=0.0, le=1.0)
    distill_min_confidence: float = Field(ge=0.0, le=1.0)
    cache_ttl_sec: int = Field(ge=0)

    @model_validator(mode="after")
    def _validate_order(self) -> SemanticThresholds:
        if self.semantic_allow >= self.semantic_block:
            raise ValueError("semantic_allow must be strictly less than semantic_block")
        return self


class EngineProfile(BaseModel):
    provider: str
    decision_model: str
    text_model: str
    vision_model: str
    embed_model: str
    embed_dim: int = Field(ge=1)
    thinking_level: ThinkingLevel
    thinking_budget: int
    max_concurrency: int = Field(ge=1)

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump()


class DomainLists(BaseModel):
    hard_block_domains: list[str]
    blocked_domains: list[str]
    allowed_domains: list[str]
    allowed_url_patterns: list[str] = Field(default_factory=list)
    allowed_apps: list[str] = Field(default_factory=list)
    blocked_url_patterns: list[str]
    blocked_keywords: list[str]
    blocked_apps: list[str] = Field(default_factory=list)
    blocked_title_regexes: list[str] = Field(default_factory=list)
    blocked_channels: list[str] = Field(default_factory=list)


class PolicyConfig(BaseModel):
    """Complete filtering policy, domain lists, and engine profiles (zero API keys)."""

    mode: ModeType
    censorship_mode: CensorshipMode
    blocked_categories: list[str]
    allowed_topics: list[str]
    custom_prompt: str
    active_engine: str
    thresholds: SemanticThresholds
    domains: DomainLists
    engines: dict[str, EngineProfile]

    @model_validator(mode="after")
    def _validate_engines(self) -> PolicyConfig:
        if not self.engines:
            raise ValueError("policy.engines must contain at least one engine profile")
        return self

    def active_profile(self) -> EngineProfile:
        if self.active_engine in self.engines:
            return self.engines[self.active_engine]
        first_key = next(iter(self.engines))
        return self.engines[first_key]

    def topic_fingerprint(self, embed_model: str, embed_dim: int) -> str:
        payload = {
            "blocked": [c.strip().lower() for c in self.blocked_categories if c.strip()],
            "allowed": [t.strip().lower() for t in self.allowed_topics if t.strip()],
            "model": embed_model,
            "dim": int(embed_dim),
        }
        encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump()


class NetworkConfig(BaseModel):
    """Declarative configuration for the Level 3 transparent browser interceptor."""

    enabled: bool
    core_url: str
    mode: str
    listen_host: str
    listen_port: int = Field(ge=1, le=65535)
    http3_enabled: bool
    strip_alt_svc: bool
    virtual_bridge_prefix: str
    bridge_token_ttl_sec: int = Field(ge=60)
    inject_enabled: bool
    filter_html_on_the_fly: bool
    strip_blocked_embeds: bool
    sync_filter_timeout_ms: int = Field(ge=20)
    async_bridge_timeout_ms: int = Field(ge=500)
    max_inspect_body_bytes: int = Field(ge=65536)
    target_browser_processes: list[str]
    sni_bypass_hosts: list[str]
    inject_skip_hosts: list[str]

    @model_validator(mode="after")
    def _normalize(self) -> NetworkConfig:
        self.virtual_bridge_prefix = "/" + (self.virtual_bridge_prefix or "/.__zeronoise__").strip("/")
        self.core_url = (self.core_url or "").strip().rstrip("/")
        if not self.core_url:
            raise ValueError("network.core_url cannot be empty")
        self.target_browser_processes = _clean_list(self.target_browser_processes)
        self.sni_bypass_hosts = _clean_list(self.sni_bypass_hosts)
        self.inject_skip_hosts = _clean_list(self.inject_skip_hosts)
        return self

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump()

    def is_sni_bypassed(self, host: str) -> bool:
        raw = (host or "").strip().lower()
        if not raw:
            return True
        if _is_loopback_or_ip(raw) and raw in {h.lower() for h in self.sni_bypass_hosts}:
            return True
        if raw.strip("[]") == "::1" and "::1" in self.sni_bypass_hosts:
            return True
        return any(_host_matches(raw, entry) for entry in self.sni_bypass_hosts)

    def should_skip_injection(self, host: str) -> bool:
        raw = (host or "").strip().lower()
        if not raw:
            return True
        if self.is_sni_bypassed(raw):
            return True
        return any(_host_matches(raw, entry) for entry in self.inject_skip_hosts)

    def build_local_mode_spec(self, *, force_local: bool = False) -> str:
        base = "local" if force_local else (self.mode or "system_proxy").strip()
        if base == "local" and self.target_browser_processes:
            return f"local:{','.join(self.target_browser_processes)}"
        if base == "system_proxy":
            return "regular"
        return base

    def build_proxy_mode_spec(self, *, upstream_proxy: str = "", mode_override: str | None = None) -> str:
        base = (mode_override or self.mode or "system_proxy").strip()
        if base == "local":
            return self.build_local_mode_spec(force_local=True)
        up = (upstream_proxy or "").strip()
        if up:
            return f"upstream:{up}"
        return "regular"

    def build_mitmproxy_ignore_hosts_regex(self, *, extra_hosts: list[str] | tuple[str, ...] = ()) -> str:
        """Builds an anchored host[:port] regex suitable for mitmproxy --ignore-hosts."""
        patterns: list[str] = [r"localhost", r"127\.0\.0\.1", r"\[::1\]", r"::1"]
        seen = {"localhost", "127.0.0.1", "::1"}
        for entry in (*self.sni_bypass_hosts, *extra_hosts):
            raw_entry = (entry or "").strip().lower()
            if not raw_entry:
                continue
            norm = raw_entry if _is_loopback_or_ip(raw_entry) else (normalize_domain(raw_entry) or raw_entry)
            if not norm or norm in seen:
                continue
            seen.add(norm)
            escaped = re.escape(norm)
            if _is_loopback_or_ip(norm):
                patterns.append(escaped)
            else:
                patterns.append(rf"(?:[^.]+\.)*{escaped}")
        return rf"^(?:{'|'.join(patterns)})(?::\d+)?$"


class AgentConfig(BaseModel):
    """Configuration for the OpenClaw-style Google moderator agent and desktop shell."""

    mode: AgentMode
    heartbeat_interval_sec: int = Field(ge=10)
    auto_apply_min_confidence: float = Field(ge=0.5, le=1.0)
    max_pending_batch: int = Field(ge=1, le=100)
    frame_visible: bool
    drawer_open: bool
    computer_use_enabled: bool
    shell_theme: ShellTheme
    pet_visible: bool
    pet_dock_y_ratio: float = Field(ge=0.05, le=0.95)
    pet_collapsed: bool
    pet_widget_mode: PetWidgetMode = "pet"

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump()


class TimerConfig(BaseModel):
    """Configuration for Focus & Auto-Break Pomodoro timer integrated with Core pause mode."""

    focus_minutes: int = Field(ge=1, le=240)
    break_minutes: int = Field(ge=1, le=120)
    auto_start_break: bool
    auto_start_focus: bool
    pause_filtering_on_break: bool

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump()


class HygieneTweakConfig(BaseModel):
    id: str
    category: str
    risk_level: Literal["safe", "moderate"]
    subkey: str
    value_name: str
    value_type: Literal["REG_DWORD", "REG_SZ"]
    desired_value: int | str
    description: str

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump()


class WindowsConfig(BaseModel):
    """Configuration for Windows 11 sensors, notifications, and HKCU hygiene."""

    uia_allowed_processes: list[str]
    uia_scan_interval_ms: int = Field(ge=200)
    dhash_hamming_threshold: int = Field(ge=0, le=32)
    event_debounce_ms: int = Field(ge=200)
    vision_fallback_enabled: bool
    notifications_mode: NotificationMode
    notifications_critical_apps: list[str]
    overlay_hotkey: str
    mask_opacity: float = Field(ge=0.0, le=1.0)
    mask_darkness: float = Field(ge=0.0, le=1.0)
    mask_image_enabled: bool
    mask_image_name: str
    hygiene_tweaks: list[HygieneTweakConfig]

    @model_validator(mode="after")
    def _normalize(self) -> WindowsConfig:
        self.uia_allowed_processes = _clean_list(self.uia_allowed_processes)
        self.notifications_critical_apps = _clean_list(self.notifications_critical_apps)
        self.overlay_hotkey = (self.overlay_hotkey or "").strip()
        self.mask_image_name = (self.mask_image_name or "").strip()[:120]
        return self

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump()


class ModelPricing(BaseModel):
    """USD price per 1M tokens for BudgetGuard cost accounting."""

    input: float = Field(ge=0.0)
    output: float = Field(ge=0.0)
    thinking: float = Field(ge=0.0)

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump()


class BudgetConfig(BaseModel):
    """Hard economic guardrails enforcing the 4 cost-control invariants."""

    daily_budget_usd: float = Field(ge=0.0)
    max_vision_crops_per_day: int = Field(ge=0)
    min_live_dom_batch_size: int = Field(ge=1, le=100)
    min_heartbeat_batch_size: int = Field(ge=1, le=100)
    heartbeat_max_wait_sec: int = Field(ge=60)
    max_heartbeat_context_tokens: int = Field(ge=256, le=8000)
    cloud_embeddings_on_live_path: bool
    force_heartbeat_thinking_level: ThinkingLevel
    model_pricing_usd_per_1m: dict[str, ModelPricing]

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump()


class AppConfig(BaseModel):
    runtime: RuntimeConfig
    policy: PolicyConfig
    network: NetworkConfig
    agent: AgentConfig
    windows: WindowsConfig
    budget: BudgetConfig
    timer: TimerConfig


class EnvOverrides(BaseSettings):
    """Optional environment overrides and file-system wiring (.env / ZN_*)."""

    model_config = SettingsConfigDict(
        env_file=str(BASE_DIR / ".env"),
        env_prefix="ZN_",
        extra="ignore",
    )

    host: str | None = None
    port: int | None = None
    openai_base_url: str | None = None
    allowed_extension_ids: str | None = None

    data_dir: Path = DEFAULT_DATA_DIR
    config_dir: Path = DEFAULT_CONFIG_DIR
    db_path: Path | None = None
    user_config_path: Path | None = None

    api_token: str = ""
    google_api_key: str = ""
    openai_api_key: str = ""

    def resolved_db_path(self) -> Path:
        return Path(self.db_path) if self.db_path is not None else Path(self.data_dir) / "zeronoise.db"

    def resolved_user_config_path(self) -> Path:
        return (
            Path(self.user_config_path)
            if self.user_config_path is not None
            else Path(self.data_dir) / "config.json"
        )

    def resolved_defaults_path(self) -> Path:
        return Path(self.config_dir) / "defaults.json"

    def effective_engine_keys(self) -> dict[str, str]:
        return {
            "google": (self.google_api_key or "").strip(),
            "openai_compat": (self.openai_api_key or "").strip(),
        }

    def runtime_patch(self) -> dict[str, Any]:
        patch: dict[str, Any] = {}
        if self.host is not None and self.host.strip():
            patch["host"] = self.host.strip()
        if self.port is not None:
            patch["port"] = int(self.port)
        if self.openai_base_url is not None and self.openai_base_url.strip():
            patch["openai_base_url"] = self.openai_base_url.strip()
        if self.allowed_extension_ids is not None and self.allowed_extension_ids.strip():
            patch["allowed_extension_ids"] = _clean_list(self.allowed_extension_ids.split(","))
        return patch


def _read_json_obj(path: Path) -> dict[str, Any]:
    if not path.exists():
        raise FileNotFoundError(f"Config file not found: {path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in {path}")
    return data


def load_defaults(config_dir: Path = DEFAULT_CONFIG_DIR) -> AppConfig:
    raw = _read_json_obj(Path(config_dir) / "defaults.json")
    return AppConfig.model_validate(raw)


class ConfigManager:
    """Single thread-safe configuration handler merging defaults.json, data/config.json, and .env overrides."""

    def __init__(self, env: EnvOverrides | None = None) -> None:
        self._env = env or EnvOverrides()
        self._lock = threading.RLock()
        self._defaults_path = self._env.resolved_defaults_path()
        self._user_config_path = self._env.resolved_user_config_path()
        self._user_overrides: dict[str, Any] = {}
        self._policy_revision: int = 0
        self._config = self._load_locked()

    @property
    def policy_revision(self) -> int:
        with self._lock:
            return self._policy_revision

    @property
    def env(self) -> EnvOverrides:
        return self._env

    @property
    def data_dir(self) -> Path:
        return Path(self._env.data_dir)

    @property
    def db_path(self) -> Path:
        return self._env.resolved_db_path()

    @property
    def user_config_path(self) -> Path:
        return self._user_config_path

    def _load_locked(self) -> AppConfig:
        defaults_raw = _read_json_obj(self._defaults_path)
        overrides: dict[str, Any] = {}
        if self._user_config_path.exists():
            try:
                loaded = _read_json_obj(self._user_config_path)
                overrides = {
                    k: v
                    for k, v in loaded.items()
                    if k in {"runtime", "policy", "network", "agent", "windows", "budget", "timer"} and isinstance(v, dict)
                }
            except Exception:
                overrides = {}
        self._user_overrides = overrides

        merged = _deep_merge(defaults_raw, overrides)
        rt_patch = self._env.runtime_patch()
        if rt_patch:
            merged["runtime"] = _deep_merge(merged.get("runtime", {}), rt_patch)
        return AppConfig.model_validate(merged)

    def _save_overrides_locked(self, overrides: dict[str, Any]) -> None:
        self._user_config_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self._user_config_path.with_name(f"{self._user_config_path.name}.{os.getpid()}.tmp")
        tmp_path.write_text(
            json.dumps(overrides, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        os.replace(tmp_path, self._user_config_path)

    def reload(self) -> AppConfig:
        with self._lock:
            self._config = self._load_locked()
            self._policy_revision += 1
            return self._config.model_copy(deep=True)

    def get(self) -> AppConfig:
        with self._lock:
            return self._config.model_copy(deep=True)

    def get_runtime(self) -> RuntimeConfig:
        with self._lock:
            return self._config.runtime.model_copy(deep=True)

    def get_policy(self) -> PolicyConfig:
        with self._lock:
            return self._config.policy.model_copy(deep=True)

    def get_network(self) -> NetworkConfig:
        with self._lock:
            return self._config.network.model_copy(deep=True)

    def get_agent(self) -> AgentConfig:
        with self._lock:
            return self._config.agent.model_copy(deep=True)

    def get_windows(self) -> WindowsConfig:
        with self._lock:
            return self._config.windows.model_copy(deep=True)

    def get_budget(self) -> BudgetConfig:
        with self._lock:
            return self._config.budget.model_copy(deep=True)

    def get_timer(self) -> TimerConfig:
        with self._lock:
            return self._config.timer.model_copy(deep=True)

    def _update_section(
        self,
        section: Literal["runtime", "policy", "network", "agent", "windows", "budget", "timer"],
        patch: dict[str, Any],
    ) -> AppConfig:
        clean_patch = {k: v for k, v in patch.items() if v is not None}
        with self._lock:
            defaults_raw = _read_json_obj(self._defaults_path)
            next_overrides = _deep_merge(self._user_overrides, {section: clean_patch})
            merged = _deep_merge(defaults_raw, next_overrides)
            rt_patch = self._env.runtime_patch()
            if rt_patch:
                merged["runtime"] = _deep_merge(merged.get("runtime", {}), rt_patch)
            validated = AppConfig.model_validate(merged)
            self._save_overrides_locked(next_overrides)
            self._user_overrides = next_overrides
            self._config = validated
            if section == "policy":
                self._policy_revision += 1
            return self._config.model_copy(deep=True)

    def update_runtime(self, patch: dict[str, Any]) -> RuntimeConfig:
        return self._update_section("runtime", patch).runtime

    def update_policy(self, patch: dict[str, Any]) -> PolicyConfig:
        return self._update_section("policy", patch).policy

    def reset_policy_filters(self) -> PolicyConfig:
        """Resets all user-configured blocking filters/prompts/categories to clean defaults while preserving engine config."""
        with self._lock:
            defaults_raw = _read_json_obj(self._defaults_path)
            def_policy = dict(defaults_raw.get("policy") or {})
            def_domains = dict(def_policy.get("domains") or {})
            next_overrides = dict(self._user_overrides)
            cur_pol_override = dict(next_overrides.get("policy") or {})
            preserved_policy: dict[str, Any] = {}
            for keep_key in ("active_engine", "engines", "thresholds"):
                if keep_key in cur_pol_override:
                    preserved_policy[keep_key] = cur_pol_override[keep_key]
            preserved_policy["mode"] = def_policy.get("mode", "focus")
            preserved_policy["censorship_mode"] = def_policy.get("censorship_mode", "strict_hide")
            preserved_policy["blocked_categories"] = []
            preserved_policy["allowed_topics"] = []
            preserved_policy["custom_prompt"] = ""
            preserved_policy["domains"] = {
                "hard_block_domains": list(def_domains.get("hard_block_domains") or []),
                "blocked_domains": list(def_domains.get("blocked_domains") or []),
                "allowed_domains": list(def_domains.get("allowed_domains") or []),
                "allowed_url_patterns": list(def_domains.get("allowed_url_patterns") or []),
                "allowed_apps": list(def_domains.get("allowed_apps") or []),
                "blocked_url_patterns": list(def_domains.get("blocked_url_patterns") or []),
                "blocked_keywords": list(def_domains.get("blocked_keywords") or []),
                "blocked_apps": list(def_domains.get("blocked_apps") or []),
                "blocked_title_regexes": list(def_domains.get("blocked_title_regexes") or []),
                "blocked_channels": list(def_domains.get("blocked_channels") or []),
            }
            next_overrides["policy"] = preserved_policy
            merged = _deep_merge(defaults_raw, next_overrides)
            rt_patch = self._env.runtime_patch()
            if rt_patch:
                merged["runtime"] = _deep_merge(merged.get("runtime", {}), rt_patch)
            validated = AppConfig.model_validate(merged)
            self._save_overrides_locked(next_overrides)
            self._user_overrides = next_overrides
            self._config = validated
            self._policy_revision += 1
            return self._config.policy.model_copy(deep=True)

    def update_network(self, patch: dict[str, Any]) -> NetworkConfig:
        return self._update_section("network", patch).network

    def update_agent(self, patch: dict[str, Any]) -> AgentConfig:
        return self._update_section("agent", patch).agent

    def update_windows(self, patch: dict[str, Any]) -> WindowsConfig:
        return self._update_section("windows", patch).windows

    def update_budget(self, patch: dict[str, Any]) -> BudgetConfig:
        return self._update_section("budget", patch).budget

    def update_timer(self, patch: dict[str, Any]) -> TimerConfig:
        return self._update_section("timer", patch).timer
