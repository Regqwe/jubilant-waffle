"""FastAPI application builder with strict Origin/CORS, bearer token auth, CSP headers, and clean lifecycle."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import secrets
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse

from zeronoise import __version__
from zeronoise.adapters.http.routes import register_routes


CSP_HEADER = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "connect-src 'self' ws://127.0.0.1:* ws://localhost:*; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'none'"
)


def build_allowed_origins(port: int, extra_origins: set[str]) -> set[str]:
    origins = {
        f"http://127.0.0.1:{port}",
        f"http://localhost:{port}",
        "http://127.0.0.1",
        "http://localhost",
    }
    origins.update(extra_origins)
    return origins


def install_security_middleware(app: Any, *, allowed_origins: set[str]) -> None:
    @app.middleware("http")
    async def origin_and_csp_middleware(request: Request, call_next: Any):
        origin = request.headers.get("origin")
        is_allowed = origin is None or origin in allowed_origins

        if origin is not None and not is_allowed and request.url.path.startswith("/api/"):
            return JSONResponse({"detail": "Origin not allowed"}, status_code=403)

        if request.method == "OPTIONS" and request.url.path.startswith("/api/"):
            headers = {
                "Vary": "Origin",
                "Access-Control-Allow-Methods": "GET, POST, PUT, PATCH, DELETE, OPTIONS",
                "Access-Control-Allow-Headers": "Content-Type, X-ZeroNoise-Token",
            }
            if origin and is_allowed:
                headers["Access-Control-Allow-Origin"] = origin
            return JSONResponse({}, status_code=204, headers=headers)

        response = await call_next(request)
        if origin and is_allowed:
            response.headers["Access-Control-Allow-Origin"] = origin
            response.headers["Vary"] = "Origin"
        response.headers["X-Content-Type-Options"] = "nosniff"
        if request.url.path in {"/", "/shell"} or request.url.path.startswith("/shell/static/"):
            response.headers["Content-Security-Policy"] = CSP_HEADER
        return response


def make_auth_dependency(api_token: str):
    def require_auth(x_zeronoise_token: str | None = Header(default=None, alias="X-ZeroNoise-Token")) -> None:
        if not x_zeronoise_token or not secrets.compare_digest(x_zeronoise_token, api_token):
            raise HTTPException(status_code=401, detail="Invalid or missing X-ZeroNoise-Token")

    return Depends(require_auth)


def build_fastapi_app(container: Any) -> FastAPI:
    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        container.event_loop = asyncio.get_running_loop()
        container.log_hub.emit("INFO", "system", f"Ядро ZeroNoise v{__version__} запущено")

        async def _timer_loop() -> None:
            while True:
                await asyncio.sleep(0.5)
                tsvc = getattr(container, "timer_service", None)
                if tsvc is not None:
                    try:
                        await asyncio.to_thread(tsvc.tick)
                    except Exception:
                        pass

        timer_task = asyncio.create_task(_timer_loop())
        try:
            yield
        finally:
            timer_task.cancel()
            try:
                await timer_task
            except asyncio.CancelledError:
                pass
            except Exception:
                pass
            try:
                await container.model_router.aclose()
            except Exception:
                pass
            container.event_loop = None
            try:
                container.network_controller.stop()
            except Exception:
                pass
            container.log_hub.emit("INFO", "system", "Ядро ZeroNoise остановлено")
            container.db.close()

    app = FastAPI(title="ZeroNoise Core", version=__version__, lifespan=lifespan)
    app.state.container = container

    runtime = container.config_manager.get_runtime()
    allowed_origins = build_allowed_origins(
        runtime.port,
        runtime.allowed_ext_origins(),
    )
    install_security_middleware(app, allowed_origins=allowed_origins)
    auth_dep = make_auth_dependency(container.api_token)
    register_routes(app, container, auth_dep)
    return app
