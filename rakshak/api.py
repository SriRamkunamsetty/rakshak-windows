"""Loopback-only HTTP and WebSocket API guarded by a per-launch token."""

from __future__ import annotations

import asyncio
import hmac
from collections.abc import Awaitable, Callable, Sequence
from pathlib import Path
from typing import Any

from fastapi import (
    FastAPI,
    Request,
    Response,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.responses import FileResponse, JSONResponse

from .audit import AuditLog
from .auth import Accounts, AuthError
from .collectors import Collector
from .config import MAX_UPLOAD_BYTES, Paths
from .engine import Engine
from .jobs import JobQueue
from .response import ActionError, Responder
from .routes import Services, register
from .safelist import SafeList
from .storage import Store
from .ueba import BehaviourEngine

UI_DIR = Path(__file__).parent / "ui"
SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; "
                               "form-action 'none'; object-src 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


def create_app(*, token: str, port: int, store: Store, engine: Engine, audit: AuditLog,
               responder: Responder, jobs: JobQueue, paths: Paths,
               collectors: Sequence[Collector] = (),
               safelist: SafeList | None = None,
               ueba: BehaviourEngine | None = None,
               rule_errors: Sequence[str] = (),
               require_auth: bool = False) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
    accounts = Accounts(store, require_auth=require_auth)

    def valid_token(value: str) -> bool:
        return hmac.compare_digest(value.encode(), token.encode())

    @app.middleware("http")
    async def harden(request: Request,
                     call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        # Checking Host stops DNS-rebinding attacks from web pages.
        if request.headers.get("host") not in hosts:
            return JSONResponse({"detail": "Host not allowed"}, 400)
        length = request.headers.get("content-length", "0")
        if not length.isdigit() or int(length) > MAX_UPLOAD_BYTES + 65_536:
            return JSONResponse({"detail": "Request is too large"}, 413)
        if "transfer-encoding" in request.headers:
            return JSONResponse({"detail": "Content-Length is required"}, 411)
        # Checked here, before any body is read, so strangers cannot make the app buffer uploads.
        sent = request.headers.get("authorization", "").removeprefix("Bearer ")
        if request.url.path.startswith("/api/") and not valid_token(sent):
            return JSONResponse({"detail": "Sign-in token missing or wrong"}, 401)
    # Allow first-run admin account creation when mandatory auth has zero accounts yet.
        if request.url.path.startswith("/api/") and request.url.path != "/api/session":
            setup_post = request.url.path == "/api/users" and request.method == "POST" \
                and accounts.needs_setup()
            if setup_post:
                request.state.user = None
            else:
                user = accounts.user_for(request.headers.get("x-session", ""))
                if not user:
                    return JSONResponse({"detail": "Please sign in"}, 403)
                request.state.user = user
        response = await call_next(request)
        response.headers.update(SECURITY_HEADERS)
        return response

    @app.exception_handler(ActionError)
    async def action_error(_: Request, error: ActionError) -> JSONResponse:
        return JSONResponse({"detail": str(error)}, 409)

    for route, filename in (("/", "index.html"), ("/app.css", "app.css"), ("/app.js", "app.js"),
                            ("/views.js", "views.js")):
        app.add_api_route(route, lambda name=filename: FileResponse(UI_DIR / name))

    @app.get("/favicon.ico")
    def favicon() -> Response:
        svg = (
            '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">'
            '<polygon points="32,4 58,14 54,44 32,60 10,44 6,14" fill="#4f46e5"/>'
            '<path d="M20 32l9 10 16-20" stroke="#fff" stroke-width="6" fill="none"/></svg>'
        )
        return Response(svg, media_type="image/svg+xml")

    @app.exception_handler(AuthError)
    async def auth_error(_: Request, error: AuthError) -> JSONResponse:
        return JSONResponse({"detail": str(error)}, 403)

    register(app, Services(
        store=store, engine=engine, audit=audit, responder=responder,
        accounts=accounts, jobs=jobs, paths=paths, collectors=collectors,
        safelist=safelist or SafeList(store),
        ueba=ueba,
        rule_errors=tuple(rule_errors),
    ))

    @app.websocket("/ws")
    async def live(socket: WebSocket) -> None:
        origin = socket.headers.get("origin", "")
        if socket.headers.get("host") not in hosts or origin.removeprefix("http://") not in hosts:
            await socket.close(code=1008)
            return
        await socket.accept()
        try:
            # The token travels in the first message so it never appears in a URL or log.
            hello = await asyncio.wait_for(socket.receive_text(), 5)
            sent, _, session = hello.partition("\n")
            if not valid_token(sent) or not accounts.user_for(session):
                await socket.close(code=1008)
                return
        except (TimeoutError, WebSocketDisconnect, KeyError):
            return
        loop = asyncio.get_running_loop()
        outbox: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=500)

        def offer(message: dict[str, Any]) -> None:
            if not outbox.full():
                outbox.put_nowait(message)

        unsubscribe = engine.subscribe(lambda m: loop.call_soon_threadsafe(offer, m))
        try:
            await socket.send_json({"type": "ready"})
            while True:
                try:
                    message = await asyncio.wait_for(outbox.get(), 15)
                except TimeoutError:
                    message = {"type": "ping"}
                await socket.send_json(message)
        except (WebSocketDisconnect, RuntimeError):
            pass
        finally:
            unsubscribe()

    return app
