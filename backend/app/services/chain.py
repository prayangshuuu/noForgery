"""web3.py access to the NoForgery contract. The chain is the source of truth for verdicts."""

import json
import logging
import re
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import lru_cache
from typing import Any

from eth_account import Account
from eth_account.signers.local import LocalAccount
from eth_utils import keccak
from web3 import Web3
from web3.exceptions import ContractCustomError, ContractLogicError, Web3Exception
from web3.logs import DISCARD

from app.config import Settings, get_settings

log = logging.getLogger(__name__)

# Custom error name -> HTTP status
ERROR_STATUS = {
    "AlreadyIssued": 409,
    "AlreadyRevoked": 409,
    "AlreadyIssuer": 409,
    "NotOriginalIssuer": 403,
    "UnknownCredential": 404,
    "NotIssuer": 404,
    "ZeroHash": 422,
    "ZeroAddress": 422,
    "AccessControlUnauthorizedAccount": 403,
}

_SELECTOR_RE = re.compile(r"0x[0-9a-fA-F]{8}")


class ChainError(Exception):
    def __init__(self, code: str, status: int = 502, message: str | None = None):
        super().__init__(message or code)
        self.code = code
        self.status = status
        self.message = message or code


@dataclass(frozen=True)
class Verification:
    status: str  # valid | revoked | issuer_revoked | not_found
    exists: bool
    revoked: bool
    issuer: str | None
    issued_at: datetime | None


def _selector(abi_error: dict[str, Any]) -> str:
    types = ",".join(i["type"] for i in abi_error["inputs"])
    return "0x" + keccak(text=f"{abi_error['name']}({types})")[:4].hex()


def status_from(exists: bool, valid: bool, revoked: bool) -> str:
    if not exists:
        return "not_found"
    if revoked:
        return "revoked"
    if not valid:
        return "issuer_revoked"
    return "valid"


class Chain:
    def __init__(self, settings: Settings):
        data = json.loads(settings.abi_path.read_text())
        address = settings.contract_address or data["address"]
        self.w3 = Web3(Web3.HTTPProvider(settings.rpc_url, request_kwargs={"timeout": 30}))
        self.contract = self.w3.eth.contract(
            address=Web3.to_checksum_address(address), abi=data["abi"]
        )
        self.address = self.contract.address
        self.fund_wei = settings.issuer_fund_wei
        admin_key = settings.admin_private_key.get_secret_value()
        self.admin: LocalAccount | None = Account.from_key(admin_key) if admin_key else None
        self._errors = {_selector(e): e["name"] for e in data["abi"] if e["type"] == "error"}
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ tx helpers

    def _require_admin(self) -> LocalAccount:
        if self.admin is None:
            raise ChainError("AdminKeyMissing", 500, "NF_ADMIN_PRIVATE_KEY is not set")
        return self.admin

    def _decode_error(self, exc: Exception) -> ChainError:
        """Map revert data to a custom error name.

        Depending on the node and web3 version the data sits in `.data`, in the args, or in a
        nested dict inside the message, so scan all of them for a known 4-byte selector.
        """
        text = " ".join(str(c) for c in (getattr(exc, "data", None), *exc.args))
        for match in _SELECTOR_RE.finditer(text):
            if name := self._errors.get(match.group().lower()):
                return ChainError(name, ERROR_STATUS.get(name, 400))
        return ChainError("ContractReverted", 400, str(exc))

    def _send(self, account: LocalAccount, tx: dict[str, Any]) -> Any:
        with self._lock:
            try:
                tx.setdefault("from", account.address)
                tx["nonce"] = self.w3.eth.get_transaction_count(account.address, "pending")
                tx["chainId"] = self.w3.eth.chain_id
                signed = account.sign_transaction(tx)
                tx_hash = self.w3.eth.send_raw_transaction(signed.raw_transaction)
                receipt = self.w3.eth.wait_for_transaction_receipt(tx_hash, timeout=120)
            except (ContractCustomError, ContractLogicError) as exc:
                raise self._decode_error(exc) from exc
            except Web3Exception as exc:
                log.exception("chain transaction failed")
                raise ChainError("ChainUnavailable", 502, str(exc)) from exc
        if receipt["status"] != 1:
            raise ChainError("TransactionFailed", 502)
        return receipt

    def _call(self, account: LocalAccount, fn: Any) -> Any:
        try:
            tx = fn.build_transaction({"from": account.address})
        except (ContractCustomError, ContractLogicError) as exc:
            raise self._decode_error(exc) from exc
        except Web3Exception as exc:
            raise ChainError("ChainUnavailable", 502, str(exc)) from exc
        tx.pop("nonce", None)
        return self._send(account, tx)

    # ------------------------------------------------------------------ admin

    def fund(self, address: str) -> None:
        if self.fund_wei <= 0:
            return
        admin = self._require_admin()
        self._send(
            admin,
            {
                "to": Web3.to_checksum_address(address),
                "value": self.fund_wei,
                "gas": 21000,
                "gasPrice": self.w3.eth.gas_price,
            },
        )

    def add_issuer(self, address: str, name: str) -> str:
        admin = self._require_admin()
        fn = self.contract.functions.addIssuer(Web3.to_checksum_address(address), name)
        return self._call(admin, fn)["transactionHash"].to_0x_hex()

    def remove_issuer(self, address: str) -> str:
        admin = self._require_admin()
        fn = self.contract.functions.removeIssuer(Web3.to_checksum_address(address))
        return self._call(admin, fn)["transactionHash"].to_0x_hex()

    def balance(self, address: str) -> int:
        """Wallet balance in wei."""
        return self.w3.eth.get_balance(Web3.to_checksum_address(address))

    def is_issuer(self, address: str) -> bool:
        role = self.contract.functions.ISSUER_ROLE().call()
        return self.contract.functions.hasRole(role, Web3.to_checksum_address(address)).call()

    # ------------------------------------------------------------------ issuer

    def issue(self, private_key: str, hash_: str) -> tuple[str, str]:
        account = Account.from_key(private_key)
        receipt = self._call(account, self.contract.functions.issue(bytes.fromhex(hash_[2:])))
        events = self.contract.events.CredentialIssued().process_receipt(receipt, errors=DISCARD)
        token_id = str(events[0]["args"]["tokenId"]) if events else str(int(hash_, 16))
        return receipt["transactionHash"].to_0x_hex(), token_id

    def revoke(self, private_key: str, hash_: str) -> str:
        account = Account.from_key(private_key)
        receipt = self._call(account, self.contract.functions.revoke(bytes.fromhex(hash_[2:])))
        return receipt["transactionHash"].to_0x_hex()

    # ------------------------------------------------------------------ public

    def verify(self, hash_: str) -> Verification:
        try:
            exists, valid, revoked, issuer, issued_at = self.contract.functions.verify(
                bytes.fromhex(hash_[2:])
            ).call()
        except Web3Exception as exc:
            raise ChainError("ChainUnavailable", 502, str(exc)) from exc
        return Verification(
            status=status_from(exists, valid, revoked),
            exists=exists,
            revoked=revoked,
            issuer=issuer if exists else None,
            issued_at=datetime.fromtimestamp(issued_at, UTC) if exists else None,
        )


@lru_cache
def get_chain() -> Chain:
    return Chain(get_settings())
