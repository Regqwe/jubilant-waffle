"""Security, Windows DPAPI, Origin/CORS, CSP, path traversal, and ModelRouter key verification tests."""

from __future__ import annotations

from fastapi.testclient import TestClient
import httpx

from tests.conftest import InMemorySecretBackend
from zeronoise.adapters.dpapi_secrets import SecretManager, mask_secret, protect_bytes, sanitize_secret, unprotect_bytes
from zeronoise.adapters.http.routes import SHELL_DIR
from zeronoise.adapters.models.google import GeminiLLMModel
from zeronoise.adapters.models.openai_compat import OpenAICompatLLMModel
from zeronoise.bootstrap import create_app


def test_dpapi_and_per_provider_key_isolation(tmp_env) -> None:
    raw = b"AIzaSy-secret-key-9999"
    enc = protect_bytes(raw)
    assert enc != raw
    assert unprotect_bytes(enc) == raw

    app = create_app(env=tmp_env)
    headers = {"X-ZeroNoise-Token": tmp_env.api_token}
    with TestClient(app) as client:
        r_g = client.put(
            "/api/secrets/engine-key",
            headers=headers,
            json={"provider": "google", "api_key": "AIzaSyTestGoogleKey1234"},
        )
        assert r_g.status_code == 200
        assert r_g.json()["secret_backend"] == "windows_dpapi"
        assert r_g.json()["key_masked"] == "***1234"
        assert (tmp_env.data_dir / "engine_key_google.dpapi").exists()

        r_o = client.put(
            "/api/secrets/engine-key",
            headers=headers,
            json={"provider": "openai_compat", "api_key": "sk-test-openai-5678"},
        )
        assert r_o.status_code == 200
        assert r_o.json()["key_masked"] == "***5678"

        # Update policy -> user config.json must never contain keys
        p_up = client.put("/api/policy", headers=headers, json={"mode": "balanced"})
        assert p_up.status_code == 200
        cfg_text = tmp_env.resolved_user_config_path().read_text(encoding="utf-8")
        assert "AIzaSyTestGoogleKey1234" not in cfg_text
        assert "sk-test-openai-5678" not in cfg_text


def test_auth_origin_csp_and_static_traversal(tmp_env) -> None:
    app = create_app(env=tmp_env, secret_backend=InMemorySecretBackend())
    with TestClient(app) as client:
        h = client.get("/api/health")
        assert h.status_code == 200
        assert set(h.json().keys()) == {"status", "version"}

        for method, path in [
            ("GET", "/api/status"),
            ("GET", "/api/models"),
            ("GET", "/api/policy"),
            ("GET", "/api/stats"),
            ("POST", "/api/classify"),
            ("GET", "/api/hub/state"),
        ]:
            assert client.request(method, path).status_code == 401
            assert client.request(method, path, headers={"X-ZeroNoise-Token": "wrong"}).status_code == 401

        evil = client.get(
            "/api/status",
            headers={"Origin": "https://evil.example", "X-ZeroNoise-Token": tmp_env.api_token},
        )
        assert evil.status_code == 403
        assert evil.headers.get("access-control-allow-origin") != "*"

        ext_ok = client.get(
            "/api/status",
            headers={
                "Origin": "chrome-extension://abcdefabcdefabcdefabcdefabcdefab",
                "X-ZeroNoise-Token": tmp_env.api_token,
            },
        )
        assert ext_ok.status_code == 200
        assert ext_ok.headers.get("access-control-allow-origin") == "chrome-extension://abcdefabcdefabcdefabcdefabcdefab"

        # Invalid thresholds patch returns 422 via HTTP
        bad_policy = client.put(
            "/api/policy",
            headers={"X-ZeroNoise-Token": tmp_env.api_token},
            json={"thresholds": {"semantic_allow": 0.9, "semantic_block": 0.5}},
        )
        assert bad_policy.status_code == 422

        dash = client.get("/")
        assert dash.status_code == 200
        csp = dash.headers.get("content-security-policy", "")
        assert "script-src 'self'" in csp
        assert "object-src 'none'" in csp
        assert "onclick=" not in dash.text.lower()

        assert client.get("/static/..%2F..%2Fpyproject.toml").status_code in {400, 404}
        assert client.get("/static/app.py").status_code == 404

        shell_resp = client.get("/shell")
        assert shell_resp.status_code == 200
        shell_csp = shell_resp.headers.get("content-security-policy", "")
        assert "script-src 'self'" in shell_csp
        assert "object-src 'none'" in shell_csp
        assert "onclick=" not in shell_resp.text.lower()
        assert "btnTestEngineKey" in shell_resp.text
        assert "btnOpenExploreFromBlocking" in shell_resp.text
        assert "btnFullReset" in shell_resp.text
        assert "btnSaveAbstractPrompt" not in shell_resp.text
        assert "btnAddRule" not in shell_resp.text
        assert "modelsRouterList" in shell_resp.text
        assert "liveLogsList" in shell_resp.text
        assert "btnTogglePause" in shell_resp.text
        assert "themeSelect" not in shell_resp.text
        assert "memoryEditor" not in shell_resp.text
        shell_js = (SHELL_DIR / "shell.js").read_text(encoding="utf-8").lower()
        assert "onclick=" not in shell_js
        assert "innerhtml" not in shell_js
        assert client.get("/shell/static/..%2Fapp.py").status_code in {400, 404}


def test_secret_quote_sanitization_and_live_key_verification(tmp_env) -> None:
    assert sanitize_secret(" 'AIzaTestKey1234' ") == "AIzaTestKey1234"
    assert sanitize_secret('"`AIzaTestKey1234`"') == "AIzaTestKey1234"
    assert mask_secret("'AIzaTestKey1234'") == "***1234"

    def mock_handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "generativelanguage.googleapis.com" in url:
            key = request.headers.get("x-goog-api-key", "")
            if key == "AIzaValidKey9999":
                return httpx.Response(
                    200,
                    json={
                        "models": [
                            {"name": "models/gemini-3.5-flash-lite"},
                            {"name": "models/gemini-embedding-001"},
                        ]
                    },
                )
            return httpx.Response(
                400,
                json={"error": {"message": f"API key not valid: {key}"}},
            )
        if url.endswith("/models"):
            auth = request.headers.get("authorization", "")
            if auth == "Bearer sk-valid-oai":
                return httpx.Response(200, json={"data": [{"id": "gpt-4o-mini"}]})
            return httpx.Response(401, json={"error": {"message": "Incorrect API key"}})
        return httpx.Response(404)

    backend = InMemorySecretBackend()
    sec_mgr = SecretManager(backend)
    mock_http = httpx.AsyncClient(transport=httpx.MockTransport(mock_handler))
    g_llm = GeminiLLMModel(secret_manager=sec_mgr, client=mock_http)
    o_llm = OpenAICompatLLMModel(base_url="https://api.openai.com/v1", secret_manager=sec_mgr, client=mock_http)

    app = create_app(
        env=tmp_env,
        secret_backend=backend,
        llm_overrides={"google": g_llm, "openai_compat": o_llm},
    )
    headers = {"X-ZeroNoise-Token": tmp_env.api_token}

    with TestClient(app) as client:
        # 1. Save Google key wrapped in accidental quotes -> stripped cleanly
        r_save = client.put(
            "/api/secrets/engine-key",
            headers=headers,
            json={"provider": "google", "api_key": "'AIzaValidKey9999'"},
        )
        assert r_save.status_code == 200
        assert r_save.json()["key_masked"] == "***9999"

        # 2. Verify saved key (empty api_key in POST uses stored DPAPI key)
        r_ok = client.post(
            "/api/secrets/test-engine-key",
            headers=headers,
            json={"provider": "google", "api_key": ""},
        )
        assert r_ok.status_code == 200
        d_ok = r_ok.json()
        assert d_ok["valid"] is True
        assert d_ok["models_count"] == 2
        assert d_ok["configured_models"]["text_model"]["listed"] is True

        # 3. Verify explicit bad Google key reports error WITHOUT leaking raw secret
        r_bad = client.post(
            "/api/secrets/test-engine-key",
            headers=headers,
            json={"provider": "google", "api_key": "'AIzaBadKey0000'"},
        )
        assert r_bad.status_code == 200
        d_bad = r_bad.json()
        assert d_bad["valid"] is False
        assert d_bad["had_extra_quotes"] is True
        assert "AIzaBadKey0000" not in d_bad["error"]

        # 4. Verify OpenAI-compatible key check
        r_oai = client.post(
            "/api/secrets/test-engine-key",
            headers=headers,
            json={"provider": "openai_compat", "api_key": "sk-valid-oai"},
        )
        assert r_oai.status_code == 200
        assert r_oai.json()["valid"] is True
