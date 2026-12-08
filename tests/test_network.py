"""Tests for Level 3 bridge security, CSP/HTML injection, universal on-the-fly HTML editing, CA status, and mitmproxy adapter."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
import re

import httpx

from tests.conftest import InMemorySecretBackend, extract_texts_from_google_embed, text_to_cluster_vector
from zeronoise.adapters.dpapi_secrets import SecretManager
from zeronoise.adapters.models.google import GeminiEmbeddingModel, GeminiLLMModel
from zeronoise.adapters.network.proxy import (
    ASSETS_DIR,
    HttpCoreBridgeClient,
    MitmHttpFlowAdapter,
    ZeroNoiseMitmAddon,
    build_mitm_addon,
)
from zeronoise.adapters.network.windows_env import WindowsCaManager, build_mitmdump_command
from zeronoise.bootstrap import create_app
from zeronoise.config import ConfigManager, load_defaults
from zeronoise.core.application.network_filter import NetworkFilterService
from zeronoise.core.domain.network import (
    CspRewriter,
    HtmlInjector,
    PageBridgeTokenSigner,
    extract_ssr_blocks,
    is_spa_hydrated_html,
    remove_html_spans,
    replace_html_spans_with_blackout,
    strip_blocked_embeds,
)


CONFIG_DIR = Path(__file__).resolve().parents[1] / "config"


class FakeFlow:
    """In-memory implementation of NetworkFlowPort for deterministic async testing."""

    def __init__(
        self,
        *,
        method: str = "GET",
        scheme: str = "https",
        host: str = "feed.example",
        port: int = 443,
        path: str = "/",
        request_headers: dict[str, str] | None = None,
        request_body: bytes = b"",
        response_status: int | None = None,
        response_headers: dict[str, str] | None = None,
        response_body: bytes | None = None,
    ) -> None:
        self.method = method
        self.scheme = scheme
        self.host = host
        self.port = port
        self.path = path
        self.url = f"{scheme}://{host}{path}"
        self.request_headers: dict[str, str] = dict(request_headers or {})
        self.request_body = request_body
        self.response_status = response_status
        self.response_headers: dict[str, str] = dict(response_headers or {})
        self.response_body = response_body

    def has_response(self) -> bool:
        return self.response_status is not None

    def set_response(self, status: int, body: bytes, headers: dict[str, str]) -> None:
        self.response_status = status
        self.response_body = body
        self.response_headers = dict(headers)

    def set_response_header(self, name: str, value: str) -> None:
        for existing in list(self.response_headers.keys()):
            if existing.lower() == name.lower():
                del self.response_headers[existing]
        self.response_headers[name] = value

    def delete_response_header(self, name: str) -> None:
        for existing in list(self.response_headers.keys()):
            if existing.lower() == name.lower():
                del self.response_headers[existing]

    def update_response_body(self, body: bytes) -> None:
        self.response_body = body


def _make_core_app_and_service(tmp_env):
    gemini_calls = {"flash": 0, "embed": 0}

    def gemini_mock(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        body = json.loads(request.content.decode("utf-8"))
        if ":batchEmbedContents" in url:
            gemini_calls["embed"] += 1
            texts = extract_texts_from_google_embed(body)
            return httpx.Response(
                200,
                json={"embeddings": [{"values": text_to_cluster_vector(t, dim=256)} for t in texts]},
            )
        if ":generateContent" in url:
            gemini_calls["flash"] += 1
            user_text = body["contents"][0]["parts"][0]["text"]
            items = json.loads(user_text.split("Элементы для классификации:\n", 1)[1])
            results = []
            for it in items:
                is_noise = "невероятный секрет" in it["title"].lower()
                results.append(
                    {
                        "id": it["id"],
                        "verdict": "BLOCK" if is_noise else "ALLOW",
                        "noise_score": 0.91 if is_noise else 0.12,
                        "confidence": 0.91,
                        "category": "кликбейт" if is_noise else "обучение",
                        "reason": "Классифицировано Gemini",
                    }
                )
            return httpx.Response(
                200,
                json={
                    "candidates": [
                        {"content": {"parts": [{"text": json.dumps({"results": results}, ensure_ascii=False)}]}}
                    ]
                },
            )
        return httpx.Response(404)

    backend = InMemorySecretBackend()
    secret_mgr = SecretManager(backend, env_engine_keys={"google": "AIza-net-test"})
    mock_http = httpx.AsyncClient(transport=httpx.MockTransport(gemini_mock))
    g_llm = GeminiLLMModel(secret_manager=secret_mgr, client=mock_http)
    g_emb = GeminiEmbeddingModel(secret_manager=secret_mgr, client=mock_http)

    tmp_env.google_api_key = "AIza-net-test"
    cfg_mgr = ConfigManager(tmp_env)
    # Seed explicit test policy rules (production defaults.json starts empty) & allow single-item live test classification
    cfg_mgr.update_policy(
        {
            "domains": {
                "hard_block_domains": ["doubleclick.net", "adfox.ru"],
                "blocked_keywords": ["шок", "erid:"],
            }
        }
    )
    cfg_mgr.update_budget({"min_live_dom_batch_size": 1})
    app = create_app(
        env=tmp_env,
        config_manager=cfg_mgr,
        llm_overrides={"google": g_llm},
        embedding_overrides={"google": g_emb},
        secret_backend=backend,
    )

    net_cfg = cfg_mgr.get_network()
    asgi_client = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app),
        base_url="http://127.0.0.1:8765",
    )
    bridge_client = HttpCoreBridgeClient(
        core_url="http://127.0.0.1:8765",
        api_token=tmp_env.api_token,
        client=asgi_client,
    )
    signer = PageBridgeTokenSigner(secret=b"unit-test-bridge-secret-32-bytes")
    service = NetworkFilterService(
        config=net_cfg,
        core_client=bridge_client,
        signer=signer,
        agent_js=(ASSETS_DIR / "agent.js").read_bytes(),
        agent_css=(ASSETS_DIR / "agent.css").read_bytes(),
    )
    return app, service, signer, gemini_calls, asgi_client


def _ssr_feed_html() -> bytes:
    html = """<!doctype html>
<html lang="ru">
<head><meta charset="utf-8"><title>Лента</title>
<script src="https://securepubads.g.doubleclick.net/tag/js/gpt.js"></script>
<script src="https://feed.example/app.js"></script>
</head>
<body>
  <main>
    <article id="card_shock"><h2><a href="/post/shock">ШОК! Невероятная сенсация!</a></h2><p>Кликбейт</p></article>
    <article id="card_grey"><h2><a href="https://feed.example/post/grey">Невероятный секрет продуктивности за 5 минут</a></h2><p>Автор</p></article>
    <article id="card_good"><h2><a href="https://feed.example/post/good">Архитектура систем Python</a></h2><p>Инженерный разбор</p></article>
    <aside id="ad_box"><iframe src="https://adfox.ru/banner.html"></iframe><p>Партнёрский блок</p></aside>
  </main>
</body>
</html>"""
    return html.encode("utf-8")


def test_bridge_tokens_csp_injection_and_sni_regex() -> None:
    signer = PageBridgeTokenSigner(secret=b"test-secret-key-32-bytes-minimum!")
    token, nonce = signer.issue("www.portal.example", ttl_sec=120, now=1000)
    assert nonce
    assert signer.verify(token, "portal.example", now=1050)
    assert not signer.verify(token, "evil.example", now=1050)
    assert not signer.verify(token, "portal.example", now=1200)
    assert not signer.verify(token + "x", "portal.example", now=1050)

    assert CspRewriter.rewrite(None, nonce="N1") == (None, False)
    legacy = "default-src https:; script-src 'self' 'unsafe-inline'; style-src 'unsafe-inline'"
    rew_leg, use_leg = CspRewriter.rewrite(legacy, nonce="N1")
    assert use_leg is False and "'nonce-" not in (rew_leg or "") and "'unsafe-inline'" in (rew_leg or "")

    strict = "default-src 'none'; script-src 'strict-dynamic' 'nonce-orig123'; style-src 'self'; connect-src https://api.site"
    rew_str, use_str = CspRewriter.rewrite(strict, nonce="ZN_NONCE")
    assert use_str is True and "'nonce-ZN_NONCE'" in (rew_str or "") and "connect-src https://api.site 'self'" in (rew_str or "")

    assert not HtmlInjector.can_inject("application/json", "<html><head></head></html>")
    assert not HtmlInjector.can_inject("text/html", '<svg xmlns="http://www.w3.org/2000/svg"></svg>')

    html = "<!doctype html><html><head><title>Test</title></head><body><h1>Hi</h1></body></html>"
    injected, ok = HtmlInjector.inject(
        html,
        bridge_prefix="/.__zeronoise__",
        bridge_token='tok"bad<1>',
        nonce="N123",
        preblocked_urls=["https://feed.example/post/1"],
    )
    assert ok
    assert 'data-zn-token="tok&quot;bad&lt;1&gt;"' in injected
    assert 'data-zn-preblocked=' in injected
    assert 'nonce="N123"' in injected
    assert not HtmlInjector.can_inject("text/html", injected)

    net = load_defaults(CONFIG_DIR).network
    rx = re.compile(net.build_mitmproxy_ignore_hosts_regex(), re.IGNORECASE)
    assert rx.match("accounts.google.com:443") and rx.match("sub.online.sberbank.ru:443")
    assert not rx.match("feed.example:443") and not rx.match("evil-github.com:443")


def test_universal_html_embed_stripping_and_ssr_protection() -> None:
    raw = (
        '<script src="https://doubleclick.net/ad.js"></script>'
        '<iframe src="https://sub.adfox.ru/frame.html"></iframe>'
        '<script src="https://cdn.example/app.js"></script>'
    )
    cleaned, count = strip_blocked_embeds(raw, blocked_domains={"doubleclick.net", "adfox.ru"})
    assert count == 2
    assert "doubleclick.net" not in cleaned and "adfox.ru" not in cleaned
    assert "cdn.example/app.js" in cleaned

    single_article = (
        "<!doctype html><html><head></head><body>"
        "<article><h1>Статья о системном программировании на Python</h1><p>"
        + ("подробный текст " * 30)
        + "</p></article></body></html>"
    )
    assert extract_ssr_blocks(single_article, base_url="https://blog.example/1") == []

    spa_html = (
        '<!doctype html><html><head></head><body><div id="__next">'
        '<article><a href="/x">Engineering Post 1</a></article>'
        '<article><a href="/y">Engineering Post 2</a></article>'
        "</div></body></html>"
    )
    assert is_spa_hydrated_html(spa_html)
    blocks = extract_ssr_blocks(spa_html, base_url="https://spa.example/")
    assert len(blocks) == 2
    spliced = remove_html_spans(spa_html, [(blocks[0].start, blocks[0].end)])
    assert "/x" not in spliced and "/y" in spliced

    # Precision audit: <aside> wrapping <article>s or containing <nav> sidebar must be skipped
    nested_ssr = (
        "<!doctype html><html><body>"
        '<aside id="sidebar"><nav><a href="/home">Меню навигации</a></nav><p>Разделы сайта</p></aside>'
        '<aside id="wrapper">'
        '<article id="a1"><h2><a href="/1">Заголовок статьи 1</a></h2><p>Описание</p></article>'
        '<article id="a2"><h2><a href="/2">Заголовок статьи 2</a></h2><p>Описание</p></article>'
        "</aside>"
        '<aside id="promo"><a href="/ad">Скидка 90% только сегодня</a></aside>'
        "</body></html>"
    )
    nested_blocks = extract_ssr_blocks(nested_ssr, base_url="https://news.example/")
    tags_and_urls = [(b.tag, b.url) for b in nested_blocks]
    assert ("article", "https://news.example/1") in tags_and_urls
    assert ("article", "https://news.example/2") in tags_and_urls
    assert ("aside", "https://news.example/ad") in tags_and_urls
    assert len(nested_blocks) == 3  # nav sidebar & wrapper <aside> excluded

    replaced = replace_html_spans_with_blackout(
        nested_ssr,
        [(nested_blocks[0].start, nested_blocks[0].end, nested_blocks[0].tag, 'кликбейт <"x">')],
    )
    assert "Заголовок статьи 1" not in replaced
    assert "Заголовок статьи 2" in replaced
    assert '<article class="zn-ssr-blackout" data-zn-ssr-blackout="1" data-zn-ui="1"' in replaced
    assert "&lt;&quot;x&quot;&gt;" in replaced


def test_virtual_bridge_and_universal_on_the_fly_html_cache_loop(tmp_env) -> None:
    app, service, signer, gemini_calls, asgi_client = _make_core_app_and_service(tmp_env)

    async def scenario() -> None:
        try:
            # 1. Virtual bridge serves universal site-agnostic agent without innerHTML/eval
            js_flow = FakeFlow(method="GET", host="feed.example", path="/.__zeronoise__/agent.js")
            await service.handle_request(js_flow)
            assert js_flow.response_status == 200
            js_text = (js_flow.response_body or b"").decode("utf-8")
            assert "innerHTML" not in js_text and "outerHTML" not in js_text and "eval(" not in js_text
            assert "X-ZeroNoise-Token" not in js_text

            # 2. Reject missing/invalid/wrong-host/cross-site bridge calls
            bad = FakeFlow(
                method="POST",
                host="feed.example",
                path="/.__zeronoise__/classify",
                request_headers={"X-ZN-Bridge-Token": "bad"},
                request_body=b'{"items": []}',
            )
            await service.handle_request(bad)
            assert bad.response_status == 403

            tok_other, _ = signer.issue("other.example")
            wrong_host = FakeFlow(
                method="POST",
                host="feed.example",
                path="/.__zeronoise__/classify",
                request_headers={"X-ZN-Bridge-Token": tok_other},
                request_body=b'{"items": []}',
            )
            await service.handle_request(wrong_host)
            assert wrong_host.response_status == 403

            tok_feed, _ = signer.issue("feed.example")
            cross_site = FakeFlow(
                method="POST",
                host="feed.example",
                path="/.__zeronoise__/classify",
                request_headers={"X-ZN-Bridge-Token": tok_feed, "Sec-Fetch-Site": "cross-site"},
                request_body=b'{"items": []}',
            )
            await service.handle_request(cross_site)
            assert cross_site.response_status == 403

            # 3. Load 1 (fast_only=True): blocked embeds + Tier-0 "ШОК" <article> removed on-the-fly; 0 Gemini calls!
            page_1 = FakeFlow(
                method="GET",
                host="feed.example",
                path="/",
                request_headers={"Sec-Fetch-Dest": "document"},
                response_status=200,
                response_headers={"Content-Type": "text/html; charset=utf-8", "Alt-Svc": 'h3=":443"'},
                response_body=_ssr_feed_html(),
            )
            await service.handle_response(page_1)
            assert "alt-svc" not in {k.lower() for k in page_1.response_headers}
            assert gemini_calls["flash"] == 0
            html_1 = (page_1.response_body or b"").decode("utf-8")
            assert "doubleclick.net" not in html_1
            assert "adfox.ru" not in html_1
            assert "card_shock" not in html_1
            assert 'class="zn-ssr-blackout"' in html_1 and 'data-zn-ssr-blackout="1"' in html_1
            assert "card_grey" in html_1 and "card_good" in html_1
            assert "/.__zeronoise__/agent.js" in html_1

            # 4. Universal DOM agent classifies grey-zone article via /.__zeronoise__/classify
            bridge_classify = FakeFlow(
                method="POST",
                host="feed.example",
                path="/.__zeronoise__/classify",
                request_headers={"X-ZN-Bridge-Token": tok_feed, "Sec-Fetch-Site": "same-origin"},
                request_body=json.dumps(
                    {
                        "items": [
                            {
                                "id": "dom_1",
                                "app_or_domain": "feed.example",
                                "url": "https://feed.example/post/grey",
                                "title": "Невероятный секрет продуктивности за 5 минут",
                                "snippet": "Невероятный секрет продуктивности за 5 минут Автор",
                            }
                        ]
                    },
                    ensure_ascii=False,
                ).encode("utf-8"),
            )
            await service.handle_request(bridge_classify)
            assert bridge_classify.response_status == 200
            dec = json.loads((bridge_classify.response_body or b"").decode("utf-8"))["results"][0]
            assert dec["verdict"] == "BLOCK"
            assert gemini_calls["flash"] == 1

            # 5. Load 2 (fast_only=True): previously learned article now replaced by black slot ON THE FLY with 0 Gemini calls!
            page_2 = FakeFlow(
                method="GET",
                host="feed.example",
                path="/",
                request_headers={"Sec-Fetch-Dest": "document"},
                response_status=200,
                response_headers={"Content-Type": "text/html; charset=utf-8"},
                response_body=_ssr_feed_html(),
            )
            await service.handle_response(page_2)
            assert gemini_calls["flash"] == 1
            html_2 = (page_2.response_body or b"").decode("utf-8")
            assert "card_grey" not in html_2
            assert html_2.count('data-zn-ssr-blackout="1"') == 2
            assert "card_good" in html_2

            # 6. SPA hydrated HTML skips destructive splicing and passes data-zn-preblocked instead
            spa_body = (
                '<!doctype html><html><head></head><body><div id="__next">'
                '<article id="spa_1"><h2><a href="https://feed.example/post/grey">Невероятный секрет продуктивности за 5 минут</a></h2><p>Автор</p></article>'
                '<article id="spa_2"><h2><a href="https://feed.example/post/good">Архитектура систем Python</a></h2><p>Разбор</p></article>'
                "</div></body></html>"
            ).encode("utf-8")
            spa_flow = FakeFlow(
                method="GET",
                host="feed.example",
                path="/spa",
                request_headers={"Sec-Fetch-Dest": "document"},
                response_status=200,
                response_headers={"Content-Type": "text/html; charset=utf-8"},
                response_body=spa_body,
            )
            await service.handle_response(spa_flow)
            spa_out = (spa_flow.response_body or b"").decode("utf-8")
            assert "spa_1" in spa_out  # DOM preserved for React hydration
            assert "data-zn-preblocked=" in spa_out and "post/grey" in spa_out

            # 7. Bridge feedback + undo round-trip
            fb = FakeFlow(
                method="POST",
                host="feed.example",
                path="/.__zeronoise__/feedback",
                request_headers={"X-ZN-Bridge-Token": tok_feed},
                request_body=json.dumps({"text": "Инженерная заметка", "desired_action": "ALLOW"}).encode("utf-8"),
            )
            await service.handle_request(fb)
            vid = json.loads((fb.response_body or b"").decode("utf-8"))["vector_id"]

            undo = FakeFlow(
                method="POST",
                host="feed.example",
                path="/.__zeronoise__/undo",
                request_headers={"X-ZN-Bridge-Token": tok_feed},
                request_body=json.dumps({"vector_id": vid}).encode("utf-8"),
            )
            await service.handle_request(undo)
            assert json.loads((undo.response_body or b"").decode("utf-8"))["deleted_vector_id"] == vid
        finally:
            await asgi_client.aclose()

    asyncio.run(scenario())


def test_domain_blocking_charset_and_paused_mode(tmp_env) -> None:
    app, service, _signer, _calls, asgi_client = _make_core_app_and_service(tmp_env)

    async def scenario() -> None:
        try:
            ad_req = FakeFlow(method="GET", host="doubleclick.net", path="/ad.js")
            await service.handle_request(ad_req)
            assert ad_req.response_status == 204

            doc_req = FakeFlow(
                method="GET",
                host="doubleclick.net",
                path="/landing",
                request_headers={"Accept": "text/html", "Sec-Fetch-Dest": "document"},
            )
            await service.handle_request(doc_req)
            assert doc_req.response_status == 451

            auth_req = FakeFlow(method="GET", host="accounts.google.com", path="/signin")
            await service.handle_request(auth_req)
            assert auth_req.response_status is None

            cp1251_html = (
                "<!doctype html><html><head><title>Заголовок</title></head>"
                "<body><article>Текст статьи</article></body></html>"
            ).encode("windows-1251")
            html_flow = FakeFlow(
                method="GET",
                host="news.example",
                path="/",
                request_headers={"Sec-Fetch-Dest": "document"},
                response_status=200,
                response_headers={
                    "Content-Type": "text/html; charset=windows-1251",
                    "Content-Security-Policy": "default-src 'none'; script-src 'strict-dynamic' 'nonce-orig'",
                    "ETag": '"abc123"',
                },
                response_body=cp1251_html,
            )
            await service.handle_response(html_flow)
            assert "'nonce-" in html_flow.response_headers["Content-Security-Policy"]
            assert "ETag" not in html_flow.response_headers
            decoded = (html_flow.response_body or b"").decode("windows-1251")
            assert "/.__zeronoise__/agent.js" in decoded and "Заголовок" in decoded

            r_pause = await asgi_client.put(
                "/api/policy",
                headers={"X-ZeroNoise-Token": tmp_env.api_token},
                json={"mode": "paused"},
            )
            assert r_pause.status_code == 200
            service.core_client._policy_cache_ts = 0.0

            ad_paused = FakeFlow(method="GET", host="doubleclick.net", path="/ad.js")
            await service.handle_request(ad_paused)
            assert ad_paused.response_status is None
        finally:
            await asgi_client.aclose()

    asyncio.run(scenario())


def test_launcher_ca_status_mitmproxy_adapter_and_composition(tmp_env) -> None:
    from mitmproxy.test import tflow

    net_cfg = load_defaults(CONFIG_DIR).network
    cmd_sys = build_mitmdump_command(
        net_cfg,
        mitmdump_exe="C:\\venv\\Scripts\\mitmdump.exe",
        entry_script=Path("zeronoise/adapters/network/proxy.py"),
    )
    assert "--mode" in cmd_sys and "regular" in cmd_sys
    assert "--ignore-hosts" in cmd_sys and "http3=false" in cmd_sys

    local_cfg = net_cfg.model_copy(update={"mode": "local"})
    cmd_local = build_mitmdump_command(
        local_cfg,
        mitmdump_exe="C:\\venv\\Scripts\\mitmdump.exe",
        entry_script=Path("zeronoise/adapters/network/proxy.py"),
    )
    assert "--mode" in cmd_local and any(part.startswith("local:chrome.exe") for part in cmd_local)

    ca_status = WindowsCaManager().status()
    assert "cer_exists" in ca_status and "windows_current_user_root_trusted" in ca_status

    flow = tflow.tflow(resp=False)
    flow.request.host = "feed.example"
    flow.request.path = "/.__zeronoise__/agent.js"

    class DummyCore:
        async def check_domain(self, domain: str, *, source: str = "mitm"):
            return {"verdict": "ALLOW"}

        async def classify(self, items, *, fast_only: bool = False, timeout_sec=None):
            return {"results": []}

        async def send_feedback(self, *, text: str, domain: str, desired_action: str, app: str = ""):
            return {}

        async def undo_feedback(self, vector_id: int):
            return None

        async def get_policy_summary(self):
            return {"mode": "focus", "blocked_domains": []}

        async def aclose(self):
            return None

    svc = NetworkFilterService(
        config=net_cfg,
        core_client=DummyCore(),
        signer=PageBridgeTokenSigner(secret=b"adapter-test-secret-32-bytes-ok!"),
        agent_js=b"console.log('zn');",
        agent_css=b".zn-hidden{display:none;}",
    )
    addon = ZeroNoiseMitmAddon(service=svc, core_client=DummyCore())
    asyncio.run(addon.request(flow))
    assert flow.response is not None and flow.response.status_code == 200
    assert flow.response.get_content() == b"console.log('zn');"
    assert MitmHttpFlowAdapter(flow).has_response()

    built = build_mitm_addon(tmp_env)
    assert isinstance(built, ZeroNoiseMitmAddon)
    assert built.service.config.mode == "system_proxy"
    asyncio.run(built.done())


def test_browser_blackout_css_and_strict_agent_js_binding() -> None:
    import shutil
    import subprocess

    agent_css = (ASSETS_DIR / "agent.css").read_text(encoding="utf-8")
    agent_js = (ASSETS_DIR / "agent.js").read_text(encoding="utf-8")

    # Blackout replacement invariants: never collapse .zn-hidden with display:none;
    # keep exact geometry via visibility:hidden + solid #000000 overlay cover.
    assert ".zn-hidden {\n  display: none" not in agent_css
    assert "body:not(.zn-reveal-hidden) .zn-hidden:not(.zn-peek)" in agent_css
    assert "background: #000000 !important;" in agent_css
    assert "visibility: hidden !important;" in agent_css
    assert ".zn-blackout-cover" in agent_css
    assert "inset: 0 !important;" in agent_css
    assert ".zn-ssr-blackout" in agent_css
    # Conditional positioning anchor only for static elements (never break fixed/sticky/absolute)
    assert ".zn-pos-rel" in agent_css
    assert ".zn-card-host {\n  position: relative" not in agent_css

    # Strict 1-to-1 DOM binding, clean text isolation, caching, and SPA recycling cleanup
    for token in (
        "getCleanText",
        "isOwnUi",
        "resolveCardEligibility",
        "hasBoundAncestor",
        "hasBoundDescendant",
        "verdictCache",
        "inFlightByKey",
        "ensurePositionAnchor",
        "ensureBlackoutCover",
        "reconcileTrackedElements",
        "zn-blackout-cover",
        "data-zn-ui",
        "zn-ssr-blackout",
    ):
        assert token in agent_js, f"Missing browser precision primitive: {token}"

    assert "innerHTML" not in agent_js and "outerHTML" not in agent_js and "eval(" not in agent_js
    assert "X-ZeroNoise-Token" not in agent_js
    low = agent_js.lower()
    assert "youtubei" not in low and "ytinitialdata" not in low and "ytd-" not in low

    node_bin = shutil.which("node")
    if node_bin:
        proc = subprocess.run(
            [node_bin, "--check", str(ASSETS_DIR / "agent.js")],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"agent.js syntax check failed: {proc.stderr}"

