import hashlib
import re

HASH_PATTERN = r"^0x[0-9a-fA-F]{64}$"
_HASH_RE = re.compile(HASH_PATTERN)


def sha256_hex(data: bytes) -> str:
    return "0x" + hashlib.sha256(data).hexdigest()


def normalize_hash(value: str) -> str:
    if not _HASH_RE.match(value):
        raise ValueError("hash must be 0x followed by 64 hex characters")
    return value.lower()
