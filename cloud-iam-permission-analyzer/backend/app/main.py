"""FastAPI application factory and router registration for Cloud IAM Permission Analyzer."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.v1.analysis import analyzer_router, findings_router, recommendations_router
from app.api.v1.auth import router as auth_router
from app.api.v1.aws_iam import (
    aws_accounts_router,
    aws_connections_router,
    aws_scans_router,
    iam_policies_router,
    iam_roles_router,
    iam_users_router,
)
from app.api.v1.governance import (
    ai_security_router,
    audit_router,
    dashboard_router,
    notifications_router,
    reports_router,
    settings_router,
)
from app.api.v1.health import router as health_router
from app.api.v1.users_org import departments_router, employees_router, roles_router, users_router
from app.api.v1.workflows import access_requests_router, approvals_router, provisioning_router
from app.core.config import get_settings
from app.core.database import Base, SessionLocal, engine
from app.core.exceptions import AppError
from app.core.logging import configure_logging
from app.core.middleware import RateLimitMiddleware, RequestIdAndSecurityHeadersMiddleware
from app.seed import seed_database

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    settings = get_settings()
    configure_logging(settings.log_level)
    # Create tables automatically for non-migration local SQLite startups; production uses Alembic
    if settings.database_url.startswith("sqlite"):
        Base.metadata.create_all(bind=engine)
        db = SessionLocal()
        try:
            seed_database(db)
        finally:
            db.close()
    logger.info("Cloud IAM Permission Analyzer API started (env=%s)", settings.app_env)
    yield
    logger.info("Cloud IAM Permission Analyzer API shutting down")


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title=settings.app_name,
        version="1.0.0",
        description="Enterprise AWS IAM permission analysis, least-privilege recommendation, access governance, and OWASP Agentic AI security platform.",
        docs_url="/docs" if not settings.is_production else None,
        redoc_url="/redoc" if not settings.is_production else None,
        openapi_url="/openapi.json" if not settings.is_production else None,
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-Request-ID"],
        expose_headers=["X-Request-ID"],
    )
    app.add_middleware(RateLimitMiddleware)
    app.add_middleware(RequestIdAndSecurityHeadersMiddleware)

    @app.exception_handler(AppError)
    async def handle_app_error(_request: Request, exc: AppError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={"error": {"code": exc.code, "message": exc.message}},
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(_request: Request, exc: RequestValidationError) -> JSONResponse:
        sanitized_errors = [
            {"loc": [str(part) for part in e.get("loc", [])], "msg": e.get("msg", "Invalid input")}
            for e in exc.errors()
        ]
        return JSONResponse(
            status_code=422,
            content={"error": {"code": "VALIDATION_ERROR", "message": "Request validation failed.", "fields": sanitized_errors}},
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_error(_request: Request, exc: Exception) -> JSONResponse:
        logger.exception("Unhandled server exception: %s", type(exc).__name__)
        return JSONResponse(
            status_code=500,
            content={"error": {"code": "INTERNAL_ERROR", "message": "An unexpected internal error occurred."}},
        )

    prefix = settings.api_v1_prefix
    for r in (
        health_router,
        auth_router,
        users_router,
        employees_router,
        departments_router,
        roles_router,
        aws_accounts_router,
        aws_connections_router,
        aws_scans_router,
        iam_users_router,
        iam_roles_router,
        iam_policies_router,
        analyzer_router,
        findings_router,
        recommendations_router,
        access_requests_router,
        approvals_router,
        provisioning_router,
        reports_router,
        audit_router,
        ai_security_router,
        dashboard_router,
        notifications_router,
        settings_router,
    ):
        app.include_router(r, prefix=prefix)

    @app.get("/")
    def root() -> dict:
        return {"service": settings.app_name, "version": "1.0.0", "api_prefix": prefix}

    return app


app = create_app()
