"""Tests for ZeroNoise v1.0.0: DOM anti-flicker, full-contour exclusions, Focus/Break Timer, and widget switching."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

import zeronoise
from tests.conftest import InMemorySecretBackend
from zeronoise.adapters.http.app import build_fastapi_app
from zeronoise.adapters.windows import censor_overlay as co
from zeronoise.adapters.windows.desktop_shell import DesktopShellRunner, _MENU_TOGGLE_WIDGET_MODE
from zeronoise.adapters.windows.glass_renderer import render_timer_widget_bgra
from zeronoise.adapters.windows.inproc_client import InProcessCoreClient
from zeronoise.adapters.windows.system_workers import UiaComReader
from zeronoise.bootstrap import build_container
from zeronoise.config import load_defaults
from zeronoise.core.application.network_filter import NetworkFilterService
from zeronoise.core.domain.models import ActiveWindowContext, BBox, Observation
from zeronoise.core.domain.network import PageBridgeTokenSigner
from zeronoise.core.domain.scoring import check_item, match_window_policy
from zeronoise.core.domain.timer import format_mmss


PROJECT_ROOT = Path(__file__).resolve().parents[1]
CONFIG_DIR = PROJECT_ROOT / "config"


def test_v1_dom_anti_flicker_invariants() -> None:
    agent_css = (PROJECT_ROOT / "zeronoise" / "adapters" / "network" / "assets" / "agent.css").read_text(encoding="utf-8")
    agent_js = (PROJECT_ROOT / "zeronoise" / "adapters" / "network" / "assets" / "agent.js").read_text(encoding="utf-8")

    # 1. .zn-pending must never blur or dim cards before classification completes
    pending_block = agent_css.split(".zn-pending", 1)[1].split("}", 1)[0]
    assert "blur(" not in pending_block
    assert "opacity: 0.52" not in pending_block

    # 2. agent.js must use deferredBackoffUntil rather than unbindCard inside dec.deferred branch
    assert "deferredBackoffUntil" in agent_js
    deferred_branch = agent_js.split("if (dec.deferred)", 1)[1].split("continue;", 1)[0]
    assert "unbindCard(" not in deferred_branch
    assert "setDeferredBackoff(" in deferred_branch

    # 3. agent.js must preserve existing mask on minor text churn when normUrl is unchanged
    assert "el.dataset.znNormUrl !== nextNormUrl" in agent_js
    # 4. Periodic 1500ms interval must skip full DOM scan when neither mutations nor href changed
    assert "domMutationEpoch === lastFullScanEpoch && curHref === lastFullScanHref" in agent_js


def test_v1_exclusions_short_circuit_entire_contour(tmp_env, monkeypatch) -> None:
    # 1. Pure domain L0 precedence: allowed_url_pattern and allowed_app beat hard_block, blocked_domain, blocked_app, keywords
    policy = load_defaults(CONFIG_DIR).policy.model_copy(deep=True)
    policy.domains.hard_block_domains = ["doubleclick.net"]
    policy.domains.blocked_domains = ["youtube.com", "reddit.com"]
    policy.domains.blocked_url_patterns = ["/shorts/", "/watch"]
    policy.domains.blocked_keywords = ["шок", "пранк*"]
    policy.domains.blocked_apps = ["Code.exe", "discord.exe"]
    policy.domains.blocked_title_regexes = [".*YouTube.*"]
    policy.domains.allowed_url_patterns = ["https://youtube.com/watch?v=work123", "reddit.com/r/python"]
    policy.domains.allowed_apps = ["Code.exe"]

    # Excluded link beats blocked_domain, blocked_url_pattern, and blocked_keywords
    v_url = check_item(
        app_or_domain="www.youtube.com",
        url="https://www.youtube.com/watch?v=work123&t=45",
        title="Шок разбор архитектуры систем",
        snippet="",
        policy=policy,
    )
    assert v_url is not None and v_url.verdict == "ALLOW"
    assert "исключение" in v_url.category

    # Non-excluded link on same blocked domain still blocks
    v_other = check_item(
        app_or_domain="www.youtube.com",
        url="https://www.youtube.com/shorts/fun999",
        title="Пранк на улице",
        snippet="",
        policy=policy,
    )
    assert v_other is not None and v_other.verdict == "BLOCK"

    # Excluded app beats blocked_apps, blocked_title_regexes, and blocked_keywords
    v_app = check_item(
        app_or_domain="code.exe",
        url="",
        title="YouTube — шок плагин",
        snippet="",
        policy=policy,
    )
    assert v_app is not None and v_app.verdict == "ALLOW"
    assert match_window_policy(
        process_name="Code.exe",
        title="YouTube — редактор",
        blocked_apps=policy.domains.blocked_apps,
        blocked_title_regexes=policy.domains.blocked_title_regexes,
        allowed_apps=policy.domains.allowed_apps,
    ) is None

    # 2. MITM NetworkFilterService short-circuits requests & skips HTML editing + JS injection for excluded URLs
    class _FakeBridge:
        async def get_policy_summary(self) -> dict[str, Any]:
            return {
                "mode": "focus",
                "hard_block_domains": ["doubleclick.net"],
                "allowed_domains": [],
                "allowed_url_patterns": ["youtube.com/watch?v=work123"],
                "allowed_apps": ["Code.exe"],
                "blocked_domains": ["youtube.com"],
                "blocked_url_patterns": ["/watch"],
            }

        async def check_domain(self, domain: str, *, source: str = "mitm") -> dict[str, Any]:
            raise AssertionError("check_domain must not be called for excluded URL")

        async def classify(self, items, *, fast_only: bool = False, timeout_sec: float | None = None) -> dict[str, Any]:
            raise AssertionError("classify must not be called for excluded URL")

        async def send_feedback(self, *, text: str, domain: str, desired_action: str, app: str = "") -> dict[str, Any]:
            return {}

        async def undo_feedback(self, vector_id: int) -> dict[str, Any] | None:
            return None

    class _DummyFlow:
        def __init__(self, url: str, host: str, path: str) -> None:
            self.method = "GET"
            self.scheme = "https"
            self.host = host
            self.port = 443
            self.path = path
            self.url = url
            self.request_headers = {"Accept": "text/html", "Sec-Fetch-Dest": "document"}
            self.request_body = b""
            self.response_status = 200
            self.response_headers = {"Content-Type": "text/html; charset=utf-8"}
            self._body = b"<html><body><article>Test card</article></body></html>"
            self.response_replaced = False

        @property
        def response_body(self) -> bytes:
            return self._body

        def has_response(self) -> bool:
            return True

        def set_response(self, status: int, body: bytes, headers: dict[str, str]) -> None:
            self.response_replaced = True
            self.response_status = status
            self._body = body

        def set_response_header(self, name: str, value: str) -> None:
            self.response_headers[name] = value

        def delete_response_header(self, name: str) -> None:
            self.response_headers.pop(name, None)

        def update_response_body(self, body: bytes) -> None:
            self._body = body

    net_cfg = load_defaults(CONFIG_DIR).network
    svc = NetworkFilterService(
        config=net_cfg,
        core_client=_FakeBridge(),
        signer=PageBridgeTokenSigner(secret=b"v1-test-secret-key"),
        agent_js=b"console.log('zn');",
        agent_css=b".zn{}",
    )
    flow_excl = _DummyFlow("https://www.youtube.com/watch?v=work123", "www.youtube.com", "/watch?v=work123")
    asyncio.run(svc.handle_request(flow_excl))
    assert flow_excl.response_replaced is False
    asyncio.run(svc.handle_response(flow_excl))
    assert b"__zeronoise__" not in flow_excl.response_body

    # 3. Win32 Overlay contour short-circuits both allowed_apps and allowed_url_patterns
    assert co.match_browser_url_rule(
        "https://www.youtube.com/watch?v=work123",
        blocked_domains=["youtube.com"],
        blocked_url_patterns=["/watch"],
        allowed_url_patterns=["youtube.com/watch?v=work123"],
    ) == ""

    renderer = co.LightCensorOverlayRenderer(env=tmp_env, enable_sensors=False)
    renderer._filter_mode = "focus"
    renderer._censorship_mode = "strict_hide"
    renderer._blocked_domains = ["youtube.com"]
    renderer._blocked_apps = ["Code.exe"]
    renderer._allowed_apps = ["Code.exe"]
    renderer._allowed_url_patterns = ["youtube.com/watch?v=work123"]
    renderer._message_masks = {"stale": {"id": "stale", "target_hwnd": 1}}

    monkeypatch.setattr(
        co,
        "get_foreground_window_info",
        lambda: ActiveWindowContext(
            hwnd=9991,
            pid=111,
            process_name="Code.exe",
            title="YouTube — VS Code",
            bbox=BBox(x=0, y=0, w=1280, h=800),
        ),
    )
    monkeypatch.setattr(co, "is_window_visible_and_not_minimized", lambda _h: True)
    monkeypatch.setattr(co, "get_foreground_hwnd", lambda: 9991)
    assert renderer._scan_messages_once() is False
    assert renderer._message_masks == {}

    # Browser tab matching allowed_url_patterns must NOT probe cards
    probe_called = {"count": 0}
    monkeypatch.setattr(
        co,
        "get_foreground_window_info",
        lambda: ActiveWindowContext(
            hwnd=9992,
            pid=222,
            process_name="chrome.exe",
            title="Work Video — YouTube",
            bbox=BBox(x=0, y=0, w=1920, h=1080),
        ),
    )
    monkeypatch.setattr(co, "get_foreground_hwnd", lambda: 9992)
    monkeypatch.setattr(
        UiaComReader,
        "read_browser_address_url",
        classmethod(lambda cls, h, b: "https://www.youtube.com/watch?v=work123"),
    )

    def _fail_probe(cls, h, rect):
        probe_called["count"] += 1
        return []

    monkeypatch.setattr(UiaComReader, "probe_browser_visible_cards", classmethod(_fail_probe))
    assert renderer._scan_messages_once() is True
    assert probe_called["count"] == 0
    assert renderer._message_masks == {}

    # 4. End-to-end HTTP rules + classify
    app = create_app_with_test_client(tmp_env)
    headers = {"X-ZeroNoise-Token": tmp_env.api_token}
    with TestClient(app) as client:
        r_blk = client.post(
            "/api/rules",
            headers=headers,
            json={"kind": "blocked_domain", "value": "youtube.com", "reason": "test"},
        )
        assert r_blk.status_code == 200
        r_exc1 = client.post(
            "/api/rules",
            headers=headers,
            json={"kind": "allowed_url_pattern", "value": "youtube.com/watch?v=work123"},
        )
        assert r_exc1.status_code == 200
        r_exc2 = client.post(
            "/api/rules",
            headers=headers,
            json={"kind": "allowed_app", "value": "Code.exe"},
        )
        assert r_exc2.status_code == 200

        r_cls = client.post(
            "/api/classify",
            headers=headers,
            json={
                "items": [
                    {
                        "id": "u1",
                        "source": "dom",
                        "app_or_domain": "youtube.com",
                        "url": "https://www.youtube.com/watch?v=work123",
                        "title": "Лекция",
                    },
                    {
                        "id": "u2",
                        "source": "uia",
                        "app_or_domain": "Code.exe",
                        "title": "Work",
                    },
                ],
                "fast_only": True,
            },
        )
        assert r_cls.status_code == 200
        res = {row["id"]: row for row in r_cls.json()["results"]}
        assert res["u1"]["verdict"] == "ALLOW"
        assert res["u2"]["verdict"] == "ALLOW"


def create_app_with_test_client(tmp_env):
    return build_fastapi_app(build_container(env=tmp_env, secret_backend=InMemorySecretBackend()))


def test_v1_focus_break_timer_auto_pause_and_restore(tmp_env) -> None:
    fake_now = {"t": 1000.0}
    container = build_container(env=tmp_env, secret_backend=InMemorySecretBackend())
    try:
        # Start in balanced mode so we verify pre_break_mode restoration (not just hardcoded "focus")
        container.policy_store.update_policy({"mode": "balanced"})
        events: list[str] = []
        container.data_hub.add_publish_observer(lambda ev: events.append(ev.type))

        from zeronoise.core.application.timer_service import FocusTimerService

        tsvc = FocusTimerService(
            config_control=container.config_manager,
            policy_store=container.policy_store,
            data_hub=container.data_hub,
            clock=lambda: fake_now["t"],
        )
        container.timer_service = tsvc
        tsvc.configure({"focus_minutes": 1, "break_minutes": 1, "auto_start_break": True, "auto_start_focus": True, "pause_filtering_on_break": True})

        s0 = tsvc.start_focus()
        assert s0.phase == "focus" and s0.running is True and s0.remaining_sec == 60
        assert container.policy_store.get_policy().mode == "balanced"

        # Advance 60s -> automatic transition into break + Core switches to paused
        fake_now["t"] += 60.0
        s1 = tsvc.tick()
        assert s1 is not None
        assert s1.phase == "break"
        assert s1.completed_focus_sessions == 1
        assert container.policy_store.get_policy().mode == "paused"
        assert "timer.phase_changed" in events

        # Classify during break must return paused ALLOW
        decs = asyncio.run(
            container.orchestrator.classify_batch(
                [Observation(id="b1", source="dom", app_or_domain="youtube.com", title="Видео")],
                fast_only=True,
            )
        )
        assert decs[0].verdict == "ALLOW" and decs[0].layer == "paused"

        # Advance another 60s -> break finishes, Core restores "balanced", auto-starts focus
        fake_now["t"] += 60.0
        s2 = tsvc.tick()
        assert s2 is not None and s2.phase == "focus"
        assert container.policy_store.get_policy().mode == "balanced"

        # Manual break followed by stop() also restores pre-break mode cleanly
        tsvc.start_break(2)
        assert container.policy_store.get_policy().mode == "paused"
        s3 = tsvc.stop()
        assert s3.phase == "idle"
        assert container.policy_store.get_policy().mode == "balanced"

        # InProcessCoreClient parity for timer endpoints
        inproc = InProcessCoreClient(container, worker_id="t_inproc", role="shell", topics=["timer"])
        try:
            snap_get = inproc.get("/api/timer")
            assert snap_get["phase"] == "idle"
            snap_act = inproc.post("/api/timer/action", {"action": "start_break", "minutes": 3})
            assert snap_act["phase"] == "break"
            assert container.policy_store.get_policy().mode == "paused"
            snap_stop = inproc.post("/api/timer/action", {"action": "stop"})
            assert snap_stop["phase"] == "idle"
            assert container.policy_store.get_policy().mode == "balanced"
        finally:
            inproc.close()
    finally:
        container.db.close()


def test_v1_widget_switch_renderer_http_routes_and_shell_csp(tmp_env) -> None:
    assert zeronoise.__version__ == "1.0.0"
    assert format_mmss(125) == "02:05"
    assert format_mmss(5400) == "90:00"

    # Timer widget BGRA renderer (expanded 84x84 & collapsed 28x28)
    full_bgra = render_timer_widget_bgra(84, phase="focus", remaining_sec=1499, progress=0.25)
    assert len(full_bgra) == 84 * 84 * 4
    assert any(b != 0 for b in full_bgra)

    col_bgra = render_timer_widget_bgra(28, phase="break", remaining_sec=120, progress=0.6, collapsed=True)
    assert len(col_bgra) == 28 * 28 * 4
    assert any(b != 0 for b in col_bgra)

    # DesktopShellRunner toggles pet_widget_mode between "pet" and "timer"
    runner = DesktopShellRunner(env=tmp_env)
    try:
        assert runner._pet_widget_mode == "pet"
        runner._handle_menu_command(_MENU_TOGGLE_WIDGET_MODE)
        assert runner._pet_widget_mode == "timer"
        runner._handle_menu_command(_MENU_TOGGLE_WIDGET_MODE)
        assert runner._pet_widget_mode == "pet"
    finally:
        runner.client.close()

    # HTTP endpoints, version 1.0.0, and Shell CSP compliance
    app = create_app_with_test_client(tmp_env)
    headers = {"X-ZeroNoise-Token": tmp_env.api_token}
    with TestClient(app) as client:
        r_health = client.get("/api/health")
        assert r_health.status_code == 200 and r_health.json()["version"] == "1.0.0"

        r_timer = client.get("/api/timer", headers=headers)
        assert r_timer.status_code == 200 and r_timer.json()["phase"] == "idle"

        r_cfg = client.put("/api/timer/config", headers=headers, json={"focus_minutes": 40, "break_minutes": 10})
        assert r_cfg.status_code == 200 and r_cfg.json()["focus_minutes"] == 40

        r_brk = client.post("/api/timer/action", headers=headers, json={"action": "start_break"})
        assert r_brk.status_code == 200 and r_brk.json()["phase"] == "break"
        assert client.get("/api/policy", headers=headers).json()["mode"] == "paused"

        r_stp = client.post("/api/timer/action", headers=headers, json={"action": "stop"})
        assert r_stp.status_code == 200 and r_stp.json()["phase"] == "idle"
        assert client.get("/api/policy", headers=headers).json()["mode"] == "focus"

        r_ag = client.put("/api/agent/config", headers=headers, json={"pet_widget_mode": "timer"})
        assert r_ag.status_code == 200 and r_ag.json()["pet_widget_mode"] == "timer"

        shell_html = client.get("/shell").text
        shell_js = client.get("/shell/static/shell.js").text
        for req_id in (
            "timerClock",
            "btnTimerStartFocus",
            "btnTimerStartBreak",
            "btnSwitchWidgetMode",
            "exclusionKindSelect",
            "exclusionValueInput",
            "exclusionsList",
            "rulesList",
        ):
            assert req_id in shell_html
        assert "onclick=" not in shell_html.lower()
        assert "innerHTML" not in shell_js and "eval(" not in shell_js
