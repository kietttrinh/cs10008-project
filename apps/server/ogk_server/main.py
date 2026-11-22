"""Server composition root. Owner: SV-Server · Task: T-001, T-012"""

from __future__ import annotations

from fastapi import FastAPI

from ogk_server.web.routes import router as web_router


def create_app() -> FastAPI:
    app = FastAPI(title="OGK server", docs_url="/docs")

    @app.get("/healthz")
    async def healthz() -> dict[str, str]:
        return {"status": "ok"}

    app.include_router(web_router)
    # TODO(T-012): lifespan (SQLite WAL, foreign_keys=ON), container DI, routers api/auth,
    #              middleware rate limit + CSRF
    return app


app = create_app()
