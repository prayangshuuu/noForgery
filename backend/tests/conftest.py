from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def clear_caches() -> None:
    from app.config import get_settings
    from app.db import get_engine
    from app.services.chain import get_chain

    get_settings.cache_clear()
    get_engine.cache_clear()
    get_chain.cache_clear()
