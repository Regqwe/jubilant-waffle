"""Architectural boundary, unified model isolation, no-dead-modules, and ConfigManager tests."""

from __future__ import annotations

import ast
import json
from pathlib import Path

from pydantic import ValidationError
import pytest

from zeronoise.bootstrap import build_container
from zeronoise.config import (
    AgentConfig,
    BudgetConfig,
    ConfigManager,
    EngineProfile,
    EnvOverrides,
    ModelPricing,
    NetworkConfig,
    PolicyConfig,
    SemanticThresholds,
    TimerConfig,
    WindowsConfig,
    load_defaults,
)


PROJECT_ROOT = Path(__file__).resolve().parents[1]
ROOT = PROJECT_ROOT / "zeronoise"
CONFIG_DIR = PROJECT_ROOT / "config"
FRAMEWORKS = {
    "fastapi",
    "starlette",
    "pydantic",
    "pydantic_settings",
    "httpx",
    "sqlite3",
    "uvicorn",
    "websockets",
    "mitmproxy",
    "ctypes",
    "winreg",
}


def _imports_in(path: Path) -> list[tuple[int, str]]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    found: list[tuple[int, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                found.append((node.lineno, alias.name))
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            found.append((node.lineno, node.module))
    return found


def test_domain_and_ports_stay_framework_and_adapter_free() -> None:
    violations: list[str] = []
    domain_files = sorted((ROOT / "core" / "domain").rglob("*.py"))
    ports_file = ROOT / "core" / "ports.py"

    for py_file in [*domain_files, ports_file]:
        rel = py_file.relative_to(ROOT)
        is_domain = (ROOT / "core" / "domain") in py_file.parents
        for line, mod in _imports_in(py_file):
            top = mod.split(".")[0]
            if top in FRAMEWORKS:
                violations.append(f"{rel}:{line} imports framework {mod}")
            if mod.startswith("zeronoise.adapters"):
                violations.append(f"{rel}:{line} imports adapter {mod}")
            if mod.startswith("zeronoise.core.application"):
                violations.append(f"{rel}:{line} imports application {mod}")
            if is_domain and mod.startswith("zeronoise.core.ports"):
                violations.append(f"{rel}:{line} domain imports port {mod}")
    assert violations == []


def test_application_depends_only_on_domain_and_ports() -> None:
    violations: list[str] = []
    for py_file in sorted((ROOT / "core" / "application").rglob("*.py")):
        rel = py_file.relative_to(ROOT)
        content = py_file.read_text(encoding="utf-8")
        assert "chat_with_tools" not in content
        assert "decide_batch" not in content
        for line, mod in _imports_in(py_file):
            top = mod.split(".")[0]
            if top in FRAMEWORKS:
                violations.append(f"{rel}:{line} imports framework {mod}")
            if mod.startswith("zeronoise.adapters"):
                violations.append(f"{rel}:{line} imports adapter {mod}")
    assert violations == []


def test_model_adapters_are_isolated_from_each_other() -> None:
    violations: list[str] = []
    google_py = ROOT / "adapters" / "models" / "google.py"
    openai_py = ROOT / "adapters" / "models" / "openai_compat.py"
    ocr_py = ROOT / "adapters" / "models" / "ocr.py"
    decision_py = ROOT / "adapters" / "models" / "decision.py"
    local_emb_py = ROOT / "adapters" / "models" / "local_embed.py"
    explore_py = ROOT / "core" / "application" / "explore_agent.py"

    for line, mod in _imports_in(google_py):
        if "openai_compat" in mod:
            violations.append(f"google.py:{line} imports {mod}")
    for line, mod in _imports_in(openai_py):
        if "adapters.models.google" in mod:
            violations.append(f"openai_compat.py:{line} imports {mod}")
    for mod_py in (ocr_py, decision_py, local_emb_py):
        for line, mod in _imports_in(mod_py):
            if "adapters.models.google" in mod or "openai_compat" in mod:
                violations.append(f"{mod_py.name}:{line} imports concrete provider {mod}")
    assert violations == []

    # All prompts must live in config/prompts.yaml, never hardcoded in stages/decision/ocr/explore
    assert (CONFIG_DIR / "prompts.yaml").exists()
    for py_path in (ROOT / "core" / "application" / "stages.py", decision_py, ocr_py, explore_py):
        txt = py_path.read_text(encoding="utf-8")
        assert "Ты строгий и быстрый классификатор" not in txt
        assert "Ты точный OCR-экстрактор" not in txt
        assert "Ты инженерный ассистент режима" not in txt


def test_no_legacy_or_removed_ai_artifacts() -> None:
    for removed in (
        PROJECT_ROOT / "Dockerfile",
        PROJECT_ROOT / "docker-compose.yml",
        PROJECT_ROOT / ".dockerignore",
        ROOT / "adapters" / "secrets" / "posix_file.py",
        ROOT / "core" / "domain" / "youtube_filter.py",
        ROOT / "adapters" / "engines",
        ROOT / "adapters" / "agent_memory.py",
        ROOT / "core" / "application" / "discovery.py",
        ROOT / "core" / "application" / "audit.py",
        ROOT / "core" / "application" / "mcp_and_agent.py",
        ROOT / "core" / "application" / "pipeline.py",
        ROOT / "mcp_stdio.py",
    ):
        assert not removed.exists(), f"Unexpected artifact remains: {removed}"


def test_network_layer_is_site_agnostic() -> None:
    for rel_path in (
        ROOT / "core" / "domain" / "network.py",
        ROOT / "core" / "application" / "network_filter.py",
        ROOT / "adapters" / "network" / "assets" / "agent.js",
    ):
        content = rel_path.read_text(encoding="utf-8").lower()
        assert "youtubei" not in content and "ytinitialdata" not in content and "ytd-" not in content, (
            f"Site-specific YouTube logic found in {rel_path}"
        )


def test_python_schemas_have_no_hardcoded_business_defaults() -> None:
    for schema_cls in (
        SemanticThresholds,
        EngineProfile,
        PolicyConfig,
        NetworkConfig,
        AgentConfig,
        WindowsConfig,
        ModelPricing,
        BudgetConfig,
        TimerConfig,
    ):
        with pytest.raises(ValidationError):
            schema_cls()  # type: ignore[call-arg]


def test_unified_config_manager_defaults_validation_and_persistence(tmp_path: Path) -> None:
    cfg = load_defaults(CONFIG_DIR)
    assert cfg.policy.mode == "focus"
    assert cfg.policy.active_engine == "google"
    assert "google" in cfg.policy.engines
    assert cfg.policy.engines["google"].text_model == "gemini-3.5-flash-lite"
    assert cfg.policy.engines["google"].embed_model == "gemini-embedding-001"
    assert cfg.policy.blocked_categories == []
    assert cfg.policy.allowed_topics == []
    assert cfg.policy.custom_prompt == ""
    assert cfg.policy.domains.hard_block_domains == []
    assert cfg.policy.domains.blocked_domains == []
    assert cfg.policy.domains.allowed_domains == []
    assert cfg.policy.domains.allowed_url_patterns == []
    assert cfg.policy.domains.allowed_apps == []
    assert cfg.timer.focus_minutes == 25
    assert cfg.timer.break_minutes == 5
    assert cfg.agent.pet_widget_mode == "pet"
    assert cfg.policy.domains.blocked_url_patterns == []
    assert cfg.policy.domains.blocked_keywords == []
    assert cfg.policy.domains.blocked_apps == []
    assert cfg.policy.domains.blocked_title_regexes == []
    assert cfg.policy.domains.blocked_channels == []
    assert cfg.network.mode == "system_proxy"
    assert "chrome.exe" in cfg.network.target_browser_processes
    for required_bypass in ("accounts.google.com", "online.sberbank.ru", "localhost", "github.com"):
        assert required_bypass in cfg.network.sni_bypass_hosts

    # Custom defaults.json embed_dim must flow into SemanticMemoryService
    custom_cfg_dir = tmp_path / "custom_config"
    custom_cfg_dir.mkdir(parents=True)
    raw_defaults = json.loads((CONFIG_DIR / "defaults.json").read_text(encoding="utf-8"))
    raw_defaults["policy"]["engines"]["google"]["embed_dim"] = 128
    (custom_cfg_dir / "defaults.json").write_text(json.dumps(raw_defaults, ensure_ascii=False), encoding="utf-8")

    env = EnvOverrides(
        data_dir=tmp_path / "data",
        config_dir=custom_cfg_dir,
        host="127.0.0.2",
        port=9999,
        api_token="tok-cfg-test",
    )
    mgr = ConfigManager(env)
    assert mgr.get_runtime().host == "127.0.0.2"
    assert mgr.get_runtime().port == 9999
    assert mgr.get_policy().active_profile().embed_dim == 128

    container = build_container(env, config_manager=mgr)
    try:
        assert container.semantic_service.dim == 128
        assert container.orchestrator.stage_names() == [
            "cache",
            "fast_rules",
            "ocr",
            "semantic_memory",
            "llm_classifier",
        ]
    finally:
        container.db.close()

    # Invalid patch (semantic_allow >= semantic_block) must fail validation and leave state intact
    with pytest.raises(ValidationError):
        mgr.update_policy({"thresholds": {"semantic_allow": 0.9, "semantic_block": 0.5}})
    assert mgr.get_policy().thresholds.semantic_allow == 0.28

    # Valid updates persist to data/config.json, bump policy_revision, and survive reload()
    rev_before = mgr.policy_revision
    mgr.update_policy({"mode": "balanced"})
    assert mgr.policy_revision == rev_before + 1
    mgr.update_network({"listen_port": 8899})
    assert mgr.user_config_path.exists()

    reloaded = ConfigManager(env)
    assert reloaded.get_policy().mode == "balanced"
    assert reloaded.get_network().listen_port == 8899
    assert reloaded.get_policy().active_profile().embed_dim == 128

    # Agent & Windows config sections load cleanly and persist updates
    assert reloaded.get_policy().censorship_mode == "strict_hide"
    assert reloaded.get_agent().mode == "sleep"
    assert "Telegram.exe" in reloaded.get_windows().uia_allowed_processes
    reloaded.update_agent({"mode": "assist", "frame_visible": False})
    reloaded.update_windows({"notifications_mode": "quiet_gateway"})
    reloaded2 = ConfigManager(env)
    assert reloaded2.get_agent().mode == "assist"
    assert reloaded2.get_agent().frame_visible is False
    assert reloaded2.get_windows().notifications_mode == "quiet_gateway"
