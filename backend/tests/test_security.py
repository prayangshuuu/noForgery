import pytest
from cryptography.fernet import Fernet, InvalidToken
from fastapi import HTTPException

from app.config import Settings
from app.security import API_KEY_PREFIX, hash_api_key, new_api_key, require_admin
from app.services import crypto
from app.services.chain import status_from
from app.services.hashing import normalize_hash, sha256_hex
from tests.conftest import clear_caches


def test_api_keys_are_random_and_hashed():
    a, b = new_api_key(), new_api_key()
    assert a != b and a.startswith(API_KEY_PREFIX) and len(a) > 40
    assert hash_api_key(a) == hash_api_key(a)
    assert len(hash_api_key(a)) == 64 and a not in hash_api_key(a)


def test_require_admin_constant_time_compare():
    s = Settings(admin_token="secret-token")
    require_admin(s, "secret-token")
    for bad in ("", "secret-tokeX", "secret-token "):
        with pytest.raises(HTTPException) as e:
            require_admin(s, bad)
        assert e.value.status_code == 401


def test_require_admin_rejects_when_unconfigured():
    with pytest.raises(HTTPException):
        require_admin(Settings(admin_token=""), "")


def test_fernet_round_trip_and_rotation(monkeypatch):
    old, new = Fernet.generate_key().decode(), Fernet.generate_key().decode()
    monkeypatch.setenv("NF_MASTER_KEY", old)
    clear_caches()
    token = crypto.encrypt("0xdeadbeef")
    assert token != "0xdeadbeef" and crypto.decrypt(token) == "0xdeadbeef"

    monkeypatch.setenv("NF_MASTER_KEY", f"{new},{old}")
    clear_caches()
    assert crypto.decrypt(token) == "0xdeadbeef"
    rotated = crypto.rotate(token)

    monkeypatch.setenv("NF_MASTER_KEY", new)
    clear_caches()
    assert crypto.decrypt(rotated) == "0xdeadbeef"
    with pytest.raises(InvalidToken):
        crypto.decrypt(token)
    clear_caches()


def test_missing_master_key(monkeypatch):
    monkeypatch.setenv("NF_MASTER_KEY", "")
    clear_caches()
    with pytest.raises(RuntimeError):
        crypto.encrypt("x")
    clear_caches()


@pytest.mark.parametrize(
    ("exists", "valid", "revoked", "expected"),
    [
        (False, False, False, "not_found"),
        (True, False, True, "revoked"),
        (True, False, False, "issuer_revoked"),
        (True, True, False, "valid"),
    ],
)
def test_status_mapping(exists, valid, revoked, expected):
    assert status_from(exists, valid, revoked) == expected


def test_hash_helpers():
    h = sha256_hex(b"abc")
    assert h == "0xba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert normalize_hash(h.upper().replace("0X", "0x")) == h
    with pytest.raises(ValueError):
        normalize_hash("0x1234")
