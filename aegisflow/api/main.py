"""FastAPI application entrypoint for AegisFlow."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles

from aegisflow.api.routes import dashboard, resources
from aegisflow.config import EXPORTS_DIR, FRONTEND_DIR, settings
from aegisflow.core.logging import get_logger
from aegisflow.database.migrations import init_db

logger = get_logger("aegisflow.api")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    EXPORTS_DIR.mkdir(parents=True, exist_ok=True)
    init_db()
    logger.info("AegisFlow v%s initialized.", settings.APP_VERSION)
    yield
    logger.info("AegisFlow shutting down.")


app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description="Enterprise Network Traffic Intelligence Platform (CLI + Web)",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next) -> Response:
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response


app.include_router(dashboard.router)
app.include_router(resources.flows_router)
app.include_router(resources.devices_router)
app.include_router(resources.analytics_router)
app.include_router(resources.anomalies_router)
app.include_router(resources.policies_router)
app.include_router(resources.reports_router)
app.include_router(resources.settings_router)

assets_dir = FRONTEND_DIR / "assets"
if assets_dir.exists():
    app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")


@app.get("/", include_in_schema=False)
def serve_frontend():
    return FileResponse(str(FRONTEND_DIR / "index.html"))
