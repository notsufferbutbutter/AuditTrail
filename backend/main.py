import logging
from contextlib import asynccontextmanager
from pathlib import Path
from time import perf_counter

import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool
from fastapi.staticfiles import StaticFiles

from backend.audit.postgres import PostgresAuditRepository
from backend.audit.log_analytics import create_log_analytics_ingestor
from backend.audit.admin_routes import router as admin_router
from backend.audit.azure_monitor import router as azure_monitor_router
from backend.audit.routes import router as audit_router
from backend.auth.entra import EntraTokens
from backend.auth.google import GoogleIdentityTokens
from backend.auth.routes import router as auth_router
from backend.auth.sessions import Sessions
from backend.config import Settings
from backend.db import is_configured

logger = logging.getLogger("uvicorn.error")
frontend_dir = Path(__file__).resolve().parent.parent / "frontend/dist/audittrail/browser"


def create_app(settings: Settings | None = None) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.settings = settings or Settings.from_env()
        app.state.sessions = Sessions(app.state.settings.session_seconds)
        # Login provider is configuration: Entra ID (Azure) or Identity Platform (Google Cloud).
        app.state.identity_provider = (
            GoogleIdentityTokens(app.state.settings)
            if app.state.settings.auth_provider == "google"
            else EntraTokens(app.state.settings)
        )
        app.state.log_analytics_ingestor = create_log_analytics_ingestor(app.state.settings)
        if app.state.log_analytics_ingestor is None:
            logger.warning("Log sink not configured; event ingestion will return 503")
        else:
            logger.info("Log sink configured: %s", app.state.settings.effective_log_sink)
        # Only the real server (settings read from the environment) connects automatically;
        # tests pass explicit Settings and choose their own repository.
        if settings is None and is_configured():
            app.state.audit_repository = PostgresAuditRepository()
            logger.info("Audit storage: PostgreSQL")
        else:
            logger.warning("Audit storage not configured (set DB_AUTH or DATABASE_URL)")
        logger.info("AuditTrail started")
        try:
            yield
        finally:
            if app.state.log_analytics_ingestor is not None:
                app.state.log_analytics_ingestor.close()

    app = FastAPI(
        title="AuditTrail",
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    @app.exception_handler(psycopg.Error)
    async def database_unavailable(request: Request, exc: psycopg.Error):
        # Database down or unreachable: tell clients to retry and leave a clear trace for diagnosis.
        logger.error("Database error on %s %s: %s", request.method, request.url.path, type(exc).__name__)
        return JSONResponse(status_code=503, content={"detail": "Audit storage temporarily unavailable; retry later"})

    @app.middleware("http")
    async def log_requests(request: Request, call_next):
        started = perf_counter()
        try:
            response = await call_next(request)
        except Exception:
            # Unhandled error: still write the request line so 5xx alerts and diagnosis see it.
            logger.exception("%s %s status=500 duration_ms=%.0f", request.method, request.url.path,
                             (perf_counter() - started) * 1000)
            raise
        if request.url.path.startswith(("/api/", "/v1/")):
            response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        logger.info(
            "%s %s status=%d duration_ms=%.0f",
            request.method,
            request.url.path,
            response.status_code,
            (perf_counter() - started) * 1000,
        )
        return response

    @app.get("/health")
    def health():
        """Liveness: the process runs. Used by the platform to restart a hung container."""
        return {"status": "OK"}

    @app.get("/health/ready")
    async def ready(request: Request):
        """Readiness: can the app do its job? Checks the database and Log Analytics configuration.

        Public on purpose (monitoring tools call it), so it only returns ok/failed per check,
        never connection strings or error messages.
        """
        checks = {}
        repository = getattr(request.app.state, "audit_repository", None)
        if repository is None or not hasattr(repository, "ping"):
            checks["database"] = "not_configured"
        else:
            try:
                await run_in_threadpool(repository.ping)
                checks["database"] = "ok"
            except Exception as exc:  # noqa: BLE001 - any failure means "not ready"
                logger.error("Readiness check failed: database unreachable (%s)", type(exc).__name__)
                checks["database"] = "failed"
        checks["log_analytics"] = (
            "ok" if getattr(request.app.state, "log_analytics_ingestor", None) else "not_configured"
        )
        healthy = all(value == "ok" for value in checks.values())
        if not healthy:
            logger.warning("Readiness check not ready: %s", checks)
        return JSONResponse(status_code=200 if healthy else 503,
                            content={"status": "ready" if healthy else "not_ready", "checks": checks})

    app.include_router(auth_router)

    app.include_router(audit_router)
    app.include_router(admin_router)
    app.include_router(azure_monitor_router)

    # Registered last so that the API routes above are found first.
    if frontend_dir.is_dir():
        app.mount("/", StaticFiles(directory=frontend_dir, html=True), name="frontend")
    return app


app = create_app()
