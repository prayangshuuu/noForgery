from fastapi import APIRouter
from fastapi.responses import JSONResponse
from sqlalchemy import text

from app.config import get_settings
from app.db import get_engine
from app.services.chain import get_chain

router = APIRouter(tags=["ops"])


@router.get("/health")
def health() -> JSONResponse:
    """Liveness for DB, RPC and (optional) Ollama. 503 when DB or RPC is down."""
    body: dict[str, str | None] = {"db": "ok", "rpc": "ok", "contract": None, "ai": "disabled"}
    try:
        with get_engine().connect() as conn:
            conn.execute(text("SELECT 1"))
    except Exception:
        body["db"] = "error"
    try:
        chain = get_chain()
        body["contract"] = chain.address
        chain.w3.eth.block_number  # noqa: B018  (RPC round trip)
    except Exception:
        body["rpc"] = "error"
    settings = get_settings()
    if settings.ollama_url:
        import httpx

        try:
            httpx.get(f"{settings.ollama_url.rstrip('/')}/api/tags", timeout=3).raise_for_status()
            body["ai"] = "ok"
        except httpx.HTTPError:
            body["ai"] = "error"
    healthy = body["db"] == "ok" and body["rpc"] == "ok"
    return JSONResponse(body, status_code=200 if healthy else 503)
