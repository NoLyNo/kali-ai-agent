"""Fernet-based encryption for configuration backups and sensitive values."""

from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

from backend.core.config import DATA_DIR, get_settings


def _load_or_create_key() -> bytes:
    settings = get_settings()
    if settings.backup_encryption_key.strip():
        return settings.backup_encryption_key.strip().encode("ascii")
    key_path = DATA_DIR / ".backup.key"
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    if key_path.exists():
        return key_path.read_bytes().strip()
    key = Fernet.generate_key()
    fd = os.open(str(key_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(key)
    if os.name != "nt":
        os.chmod(key_path, 0o600)
    return key


@lru_cache
def _fernet() -> Fernet:
    return Fernet(_load_or_create_key())


def encrypt_bytes(data: bytes) -> bytes:
    return _fernet().encrypt(data)


def decrypt_bytes(token: bytes) -> bytes:
    try:
        return _fernet().decrypt(token)
    except InvalidToken as exc:
        raise ValueError("Encrypted backup could not be decrypted (invalid key or tampered data)") from exc


def write_encrypted(path: str | Path, data: bytes) -> tuple[str, str]:
    import hashlib

    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    ciphertext = encrypt_bytes(data)
    fd = os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(ciphertext)
    if os.name != "nt":
        os.chmod(target, 0o600)
    return str(target), hashlib.sha256(data).hexdigest()


def read_encrypted(path: str | Path) -> bytes:
    return decrypt_bytes(Path(path).read_bytes())
