from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded

from app.config import get_settings
from app.logging_setup import configure_logging
from app.middleware import BodySizeLimitMiddleware, RequestContextMiddleware
from app.ratelimit import limiter
from app.routers import admin, admin_ui, auth_ui, health, issuer, public, ui
from app.services.chain import ChainError
from app.web import install as install_web


def create_app() -> FastAPI:
    settings = get_settings()
    configure_logging(settings.log_level)
    application = FastAPI(title="noForgery", version="0.1.0")
    limiter.enabled = settings.rate_limit_enabled
    application.state.limiter = limiter
    application.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
    # Last added = outermost: request context wraps everything, including 413 rejections.
    application.add_middleware(BodySizeLimitMiddleware)
    application.add_middleware(RequestContextMiddleware)

    @application.exception_handler(ChainError)
    async def chain_error(_: Request, exc: ChainError) -> JSONResponse:
        return JSONResponse({"detail": exc.message, "code": exc.code}, status_code=exc.status)

    install_web(application)
    for module in (admin, issuer, public, auth_ui, admin_ui, ui, health):
        application.include_router(module.router)
    application.mount(
        "/static", StaticFiles(directory=Path(__file__).parent / "static"), name="static"
    )
    return application


app = create_app()
