import logging
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from app.config import get_settings
from app.routers import admin, issuer, public, ui
from app.services.chain import ChainError


def create_app() -> FastAPI:
    logging.basicConfig(level=get_settings().log_level)
    application = FastAPI(title="noForgery", version="0.1.0")

    @application.exception_handler(ChainError)
    async def chain_error(_: Request, exc: ChainError) -> JSONResponse:
        return JSONResponse({"detail": exc.message, "code": exc.code}, status_code=exc.status)

    for module in (admin, issuer, public, ui):
        application.include_router(module.router)
    application.mount(
        "/static", StaticFiles(directory=Path(__file__).parent / "static"), name="static"
    )
    return application


app = create_app()
