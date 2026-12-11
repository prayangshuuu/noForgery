from functools import lru_cache
from pathlib import Path

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

DEFAULT_ABI_PATH = Path(__file__).parent / "abi" / "NoForgery.json"


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="NF_", env_file=".env", extra="ignore")

    database_url: str = "sqlite:///./noforgery.db"
    rpc_url: str = "http://127.0.0.1:8545"
    chain_id: int = 31337
    contract_address: str = ""
    abi_path: Path = DEFAULT_ABI_PATH
    admin_private_key: SecretStr = SecretStr("")
    admin_token: SecretStr = SecretStr("")
    master_key: SecretStr = SecretStr("")
    issuer_fund_wei: int = 10**18
    public_base_url: str = "http://localhost:8000"
    ollama_url: str = ""
    ollama_model: str = "gemma2:9b"
    forensics_edit_tools: str = (
        "photoshop,pdfescape,sejda,ilovepdf,smallpdf,pdf-xchange,phantompdf,nitro,"
        "pdffiller,pdf candy,sodapdf,gimp,inkscape,pdf24"
    )
    explorer_url: str = ""  # e.g. https://amoy.polygonscan.com ; empty = no links
    session_max_age: int = 8 * 3600
    max_upload_mb: float = 10
    rate_limit: str = "30/minute"
    rate_limit_upload: str = "10/minute"
    rate_limit_ai: str = "3/minute"
    rate_limit_login: str = "10/minute"
    rate_limit_enabled: bool = True
    log_level: str = "INFO"

    def verify_url(self, hash_: str) -> str:
        return f"{self.public_base_url.rstrip('/')}/v/{hash_}"

    @property
    def max_upload_bytes(self) -> int:
        return int(self.max_upload_mb * 1024 * 1024)

    @property
    def secure_cookies(self) -> bool:
        return self.public_base_url.startswith("https://")

    def qr_url(self, hash_: str) -> str:
        return f"{self.public_base_url.rstrip('/')}/api/qr/{hash_}.png"


@lru_cache
def get_settings() -> Settings:
    return Settings()
