"""End-to-end tests for Stage 3: CoreDataHub, DB rules, OpenClaw Google agent, MCP, HKCU hygiene, notifications, and Win32 primitives."""

from __future__ import annotations

import json
import sys

from fastapi.testclient import TestClient
import httpx
import pytest

from tests.conftest import InMemorySecretBackend, extract_texts_from_google_embed, text_to_cluster_vector
from zeronoise.adapters.agent_memory import MarkdownAgentMemory
from zeronoise.adapters.dpapi_secrets import SecretManager
from zeronoise.adapters.engines.google import GoogleGeminiEngine
from zeronoise.adapters.windows.system_workers import UiaComReader, WinRtOcrAdapter
from zeronoise.adapters.windows.win32_common import (
    USER32,
    WS_EX_LAYERED,
    WS_EX_NOACTIVATE,
    WS_EX_TOOLWINDOW,
    WS_POPUP,
    set_exclude_from_capture,
)
from zeronoise.bootstrap import create_app
from zeronoise.core.domain.models import RegistrySnapshot, ToastNotification
from zeronoise.core.domain.windows import is_uia_process_allowed, validate_hkcu_subkey


class InMemoryHkcuRegistry:
    """Test double for HkcuRegistryPort (never touches the real Windows registry)."""

    def __init__(self, initial: dict[tuple[str, str], RegistrySnapshot] | None = None) -> None:
        self.store: dict[tuple[str, str], RegistrySnapshot] = dict(initial or {})

    def read_value(self, subkey: str, value_name: str) -> RegistrySnapshot:
        clean = validate_hkcu_subkey(subkey)
        return self.store.get((clean, value_name), RegistrySnapshot(existed=False))

    def write_value(self, subkey: str, value_name: str, value_type: str, value: int | str) -> None:
        clean = validate_hkcu_subkey(subkey)
        self.store[(clean, value_name)] = RegistrySnapshot(
            existed=True,
            value_type=value_type,
            value=value,
        )

    def delete_value(self, subkey: str, value_name: str) -> bool:
        clean = validate_hkcu_subkey(subkey)
        return self.store.pop((clean, value_name), None) is not None


class FakeNotificationListener:
    def __init__(self) -> None:
        self.removed_ids: list[int] = []

    def status(self) -> dict:
        return {"available": True, "mode": "test_double"}

    def fetch_recent(self, limit: int = 20) -> list[ToastNotification]:
        return []

    def remove_notification(self, native_id: int) -> bool:
        self.removed_ids.append(native_id)
        return True


def test_core_data_hub_ws_workers_and_active_window(tmp_env) -> None:
    app = create_app(
        env=tmp_env,
        secret_backend=InMemorySecretBackend(),
        registry_adapter=InMemoryHkcuRegistry(),
    )
    headers = {"X-ZeroNoise-Token": tmp_env.api_token}

    with TestClient(app) as client:
        with client.websocket_connect(
            f"/ws/hub?worker=test_censor&role=overlay&topics=window,policy&token={tmp_env.api_token}"
        ) as ws:
            snap = ws.receive_json()
            assert snap["type"] == "hub.snapshot"
            assert any(w["worker_id"] == "test_censor" for w in snap["payload"]["workers"])

            ws.send_json({"type": "heartbeat", "payload": {"pid": 4242, "metrics": {"fps": 60}}})

            r_win = client.post(
                "/api/window/active",
                headers=headers,
                json={
                    "hwnd": 99001,
                    "pid": 1234,
                    "process_name": "Telegram.exe",
                    "title": "Engineering Chat",
                    "bbox": {"x": 10, "y": 20, "w": 900, "h": 700},
                },
            )
            assert r_win.status_code == 200

            seen_types: set[str] = set()
            for _ in range(5):
                ev = ws.receive_json()
                seen_types.add(ev["type"])
                if "window.changed" in seen_types:
                    break
            assert "window.changed" in seen_types

            client.put("/api/policy", headers=headers, json={"censorship_mode": "soft_blur"})
            ev_pol = ws.receive_json()
            assert ev_pol["type"] == "policy.updated"
            assert ev_pol["payload"]["censorship_mode"] == "soft_blur"

        # Disconnecting ws unregisters the worker
        workers = client.get("/api/workers", headers=headers).json()["workers"]
        assert all(w["worker_id"] != "test_censor" for w in workers)


def test_mcp_server_dynamic_rules_and_openclaw_agent_with_google_tools(tmp_env) -> None:
    secret_backend = InMemorySecretBackend()
    sec_mgr = SecretManager(secret_backend, env_engine_keys={"google": "AIza-stage3-test"})
    tool_round = {"step": 0}

    def mock_handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        body = json.loads(request.content.decode("utf-8"))

        if ":batchEmbedContents" in url:
            texts = extract_texts_from_google_embed(body)
            return httpx.Response(
                200,
                json={"embeddings": [{"values": text_to_cluster_vector(t, dim=256)} for t in texts]},
            )

        sys_text = ((body.get("systemInstruction") or {}).get("parts") or [{}])[0].get("text", "")
        user_text = ""
        for p in (body["contents"][0].get("parts") or []):
            if "text" in p:
                user_text += p["text"]

        # Heartbeat curator prompt
        if "OpenClaw Heartbeat" in user_text:
            return httpx.Response(
                200,
                json={
                    "candidates": [
                        {
                            "content": {
                                "parts": [
                                    {
                                        "text": json.dumps(
                                            [
                                                {
                                                    "pending_id": 1,
                                                    "decision": "allow_exception",
                                                    "rule_kind": "allowed_domain",
                                                    "rule_value": "rust-lang.org",
                                                    "confidence": 0.94,
                                                    "reason": "Официальный сайт документации Rust",
                                                },
                                                {
                                                    "pending_id": 2,
                                                    "decision": "block_rule",
                                                    "rule_kind": "blocked_domain",
                                                    "rule_value": "clickbait.example",
                                                    "confidence": 0.68,
                                                    "reason": "Низкая уверенность, на проверку",
                                                },
                                            ],
                                            ensure_ascii=False,
                                        )
                                    }
                                ]
                            }
                        }
                    ]
                },
            )

        # Tool-calling chat test
        if "functionDeclarations" in str(body.get("tools", "")):
            tool_round["step"] += 1
            if tool_round["step"] == 1:
                return httpx.Response(
                    200,
                    json={
                        "candidates": [
                            {
                                "content": {
                                    "parts": [
                                        {
                                            "functionCall": {
                                                "name": "set_censorship_mode",
                                                "args": {"mode": "focus_full"},
                                            }
                                        },
                                        {
                                            "functionCall": {
                                                "name": "add_rule",
                                                "args": {
                                                    "kind": "blocked_keyword",
                                                    "value": "лотерея",
                                                    "reason": "Запрос пользователя из чата",
                                                },
                                            }
                                        },
                                    ]
                                }
                            }
                        ]
                    },
                )
            return httpx.Response(
                200,
                json={
                    "candidates": [
                        {
                            "content": {
                                "parts": [
                                    {"text": "Готово: включил режим focus_full и добавил триггер «лотерея» через MCP."}
                                ]
                            }
                        }
                    ]
                },
            )

        assert len(sys_text) > 10 or sys_text == ""
        return httpx.Response(200, json={"candidates": [{"content": {"parts": [{"text": "OK"}]}}]})

    mock_http = httpx.AsyncClient(transport=httpx.MockTransport(mock_handler))
    google_engine = GoogleGeminiEngine(secret_manager=sec_mgr, client=mock_http)
    fake_reg = InMemoryHkcuRegistry()

    app = create_app(
        env=tmp_env,
        secret_backend=secret_backend,
        engines_override={"google": google_engine, "openai_compat": google_engine},
        registry_adapter=fake_reg,
    )
    headers = {"X-ZeroNoise-Token": tmp_env.api_token}

    with TestClient(app) as client:
        # 1. Deferred fast_only observations enter pending_review automatically
        r_cls = client.post(
            "/api/classify",
            headers=headers,
            json={
                "fast_only": True,
                "items": [
                    {
                        "id": "p1",
                        "source": "mitm",
                        "app_or_domain": "rust-lang.org",
                        "url": "https://rust-lang.org/learn",
                        "title": "Learn Rust Systems Programming",
                    },
                    {
                        "id": "p2",
                        "source": "mitm",
                        "app_or_domain": "clickbait.example",
                        "url": "https://clickbait.example/top10",
                        "title": "Ten Surprising Facts Today",
                    },
                ],
            },
        )
        assert r_cls.status_code == 200
        pending = client.get("/api/pending", headers=headers).json()["items"]
        assert len(pending) == 2

        # 2. Heartbeat in sleep mode: high-confidence item auto-applies rule + creates applied proposal;
        # low-confidence item creates pending proposal
        hb = client.post("/api/agent/heartbeat", headers=headers)
        assert hb.status_code == 200
        hb_data = hb.json()
        assert hb_data["processed"] == 2
        assert hb_data["auto_applied"] == 1
        assert hb_data["proposed"] == 1

        # Verify dynamic rule immediately affects check-domain
        chk_rust = client.get("/api/check-domain?domain=rust-lang.org", headers=headers).json()
        assert chk_rust["verdict"] == "ALLOW"

        # Pending proposal can be approved manually
        proposals = client.get("/api/proposals", headers=headers).json()["proposals"]
        pend_prop = next(p for p in proposals if p["status"] == "pending")
        app_prop = client.post(f"/api/proposals/{pend_prop['id']}/apply", headers=headers)
        assert app_prop.status_code == 200
        assert client.get("/api/check-domain?domain=clickbait.example", headers=headers).json()["verdict"] == "BLOCK"

        # 1-click Undo of applied proposal removes its rule
        applied_prop = next(p for p in proposals if p["status"] == "applied")
        undo_res = client.post(f"/api/proposals/{applied_prop['id']}/reject", headers=headers)
        assert undo_res.status_code == 200
        assert undo_res.json()["status"] == "undone"

        # 3. Chat with Google Agent executes MCP tools via function calling
        chat_res = client.post(
            "/api/agent/chat",
            headers=headers,
            json={"message": "Включи строгий фокус и блокируй слово лотерея"},
        )
        assert chat_res.status_code == 200
        assistant = chat_res.json()["assistant"]
        assert "focus_full" in assistant["content"]
        tool_names = [t["name"] for t in assistant["tool_calls"]]
        assert "set_censorship_mode" in tool_names
        assert "add_rule" in tool_names

        # 4. External MCP JSON-RPC 2.0 protocol check
        mcp_init = client.post(
            "/mcp",
            headers=headers,
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        )
        assert mcp_init.status_code == 200
        assert mcp_init.json()["result"]["serverInfo"]["name"] == "zeronoise-mcp"

        mcp_tools = client.post(
            "/mcp",
            headers=headers,
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        ).json()["result"]["tools"]
        assert any(t["name"] == "configure_worker" for t in mcp_tools)

        mcp_res_read = client.post(
            "/mcp",
            headers=headers,
            json={"jsonrpc": "2.0", "id": 3, "method": "resources/read", "params": {"uri": "zeronoise://memory/soul"}},
        ).json()["result"]["contents"][0]
        assert mcp_res_read["text"] == ""

        # Configure worker via MCP
        mcp_cfg = client.post(
            "/mcp",
            headers=headers,
            json={
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "configure_worker",
                    "arguments": {"section": "windows", "patch": {"uia_scan_interval_ms": 2000}},
                },
            },
        )
        assert mcp_cfg.status_code == 200
        assert client.get("/api/windows/config", headers=headers).json()["uia_scan_interval_ms"] == 2000


def test_reversible_hkcu_hygiene_notifications_and_memory_security(tmp_env, tmp_path) -> None:
    # Registry double has one pre-existing key (value=1) and one absent key
    subkey_cdm = r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager"
    subkey_exp = r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced"
    fake_reg = InMemoryHkcuRegistry(
        initial={
            (subkey_cdm, "SubscribedContent-338388Enabled"): RegistrySnapshot(
                existed=True, value_type="REG_DWORD", value=1
            )
        }
    )
    fake_notif = FakeNotificationListener()

    app = create_app(
        env=tmp_env,
        secret_backend=InMemorySecretBackend(),
        registry_adapter=fake_reg,
        notification_listener=fake_notif,
    )
    headers = {"X-ZeroNoise-Token": tmp_env.api_token}

    with TestClient(app) as client:
        # 1. HKCU Hygiene: apply safe tweaks -> backups preserve BOTH existed=True(1) and existed=False
        r_apply = client.post("/api/hygiene/apply", headers=headers, json={"risk_level": "safe"})
        assert r_apply.status_code == 200
        assert "cdm_start_suggestions" in r_apply.json()["applied"]
        assert "explorer_sync_ads" in r_apply.json()["applied"]
        assert fake_reg.read_value(subkey_cdm, "SubscribedContent-338388Enabled").value == 0
        assert fake_reg.read_value(subkey_exp, "ShowSyncProviderNotifications").existed is True

        # Re-applying must NOT overwrite original backup
        r_reapply = client.post("/api/hygiene/apply", headers=headers, json={"risk_level": "safe"})
        assert r_reapply.status_code == 200

        # Rollback restores cdm_start_suggestions to 1 and DELETES explorer_sync_ads
        r_rb = client.post("/api/hygiene/rollback", headers=headers, json={})
        assert r_rb.status_code == 200
        assert fake_reg.read_value(subkey_cdm, "SubscribedContent-338388Enabled").value == 1
        assert fake_reg.read_value(subkey_exp, "ShowSyncProviderNotifications").existed is False

        # Validate HKLM/traversal rejection
        with pytest.raises(ValueError):
            validate_hkcu_subkey(r"HKLM\SOFTWARE\Microsoft\Windows")
        with pytest.raises(ValueError):
            validate_hkcu_subkey(r"Software\..\System")

        # 2. Notifications: critical 2FA/call always ALLOW; noise dismissed and logged in digest
        r_kw = client.post(
            "/api/rules",
            headers=headers,
            json={"kind": "blocked_keyword", "value": "промокод", "origin": "user", "reason": "test spam"},
        )
        assert r_kw.status_code == 200
        r_crit = client.post(
            "/api/notifications/ingest",
            headers=headers,
            json={
                "native_id": 101,
                "app_id": "Telegram.Desktop",
                "app_name": "Telegram",
                "title": "Код подтверждения 2FA: 482910",
                "body": "Не сообщайте код никому",
            },
        )
        assert r_crit.status_code == 200
        assert r_crit.json()["verdict"] == "ALLOW"
        assert r_crit.json()["dismissed"] is False

        r_spam = client.post(
            "/api/notifications/ingest",
            headers=headers,
            json={
                "native_id": 102,
                "app_id": "Promo.App",
                "app_name": "PromoApp",
                "title": "Срочно! ШОК скидки до 90% казино!",
                "body": "промокод INSIDE",
            },
        )
        assert r_spam.status_code == 200
        assert r_spam.json()["verdict"] == "BLOCK"
        assert r_spam.json()["dismissed"] is True
        assert fake_notif.removed_ids == [102]

        digest = client.get("/api/notifications", headers=headers).json()["items"]
        assert len(digest) == 2

    # 3. OpenClaw markdown memory defaults to empty and rejects path traversal
    mem = MarkdownAgentMemory(tmp_path / "mem")
    mem.ensure_initialized()
    assert mem.read_file("SOUL.md") == ""
    mem.write_file("USER.md", "ZeroNoise custom note")
    assert "ZeroNoise" in mem.read_file("USER.md")
    with pytest.raises(ValueError):
        mem.read_file("../secrets.txt")


def test_windows_uia_whitelist_and_native_primitives() -> None:
    allowed = ["Telegram.exe", "Discord.exe"]
    assert is_uia_process_allowed("C:\\Users\\demo\\Telegram.exe", allowed) is True
    assert is_uia_process_allowed("chrome.exe", allowed) is False
    assert is_uia_process_allowed("code.exe", allowed) is False
    # Even if user accidentally lists chrome.exe, hard safety guard rejects browsers/IDEs
    assert is_uia_process_allowed("chrome.exe", ["chrome.exe", "Telegram.exe"]) is False

    if sys.platform == "win32" and USER32 is not None:
        hwnd = int(
            USER32.CreateWindowExW(
                WS_EX_LAYERED | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
                "Static",
                "zn_test_hwnd",
                WS_POPUP,
                0,
                0,
                16,
                16,
                None,
                None,
                None,
                None,
            )
            or 0
        )
        assert hwnd > 0
        try:
            assert set_exclude_from_capture(hwnd) is True
        finally:
            USER32.DestroyWindow(hwnd)

        assert UiaComReader.check_available() is True
        assert WinRtOcrAdapter.check_available() is True
