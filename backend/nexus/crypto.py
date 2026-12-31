"""
Encryption at rest for tool arguments and results.

An approval-gated call has to run later with its real arguments, so they must
be stored, but nothing requires them to be readable in the database file or a
backup. `EncryptedJSON` encrypts on write and decrypts on read. Several
comma-separated keys may be configured: the first encrypts, all of them
decrypt, which is what makes key rotation possible.
"""
from __future__ import annotations

import json
from typing import Any

from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from sqlalchemy.types import Text, TypeDecorator

from .config import get_settings


def _fernet() -> MultiFernet:
    return MultiFernet([Fernet(k) for k in get_settings().encryption_keys])


def encrypt_json(value: Any) -> str:
    return _fernet().encrypt(json.dumps(value, default=str).encode()).decode()


def decrypt_json(token: str) -> Any:
    try:
        return json.loads(_fernet().decrypt(token.encode()))
    except InvalidToken as exc:
        raise RuntimeError("stored payload cannot be decrypted with the configured NEXUS_ENCRYPTION_KEY") from exc


class EncryptedJSON(TypeDecorator):
    impl = Text
    cache_ok = True

    def process_bind_param(self, value, dialect):
        return None if value is None else encrypt_json(value)

    def process_result_value(self, value, dialect):
        return None if value is None else decrypt_json(value)
