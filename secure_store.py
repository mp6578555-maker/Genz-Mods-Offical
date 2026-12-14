"""AES-256-GCM encryption for sensitive server-side data at rest."""
import base64
import json
import os
import secrets
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_raw_key = os.environ.get("DATA_ENCRYPTION_KEY", "").strip()
if len(_raw_key) != 64:
    raise RuntimeError("Set DATA_ENCRYPTION_KEY to a 64-character hex AES-256 key in Railway Variables.")
try:
    _key = bytes.fromhex(_raw_key)
except ValueError as exc:
    raise RuntimeError("DATA_ENCRYPTION_KEY must contain exactly 64 hexadecimal characters.") from exc
if len(_key) != 32:
    raise RuntimeError("DATA_ENCRYPTION_KEY must decode to exactly 32 bytes.")
_aes = AESGCM(_key)
_PREFIX = "enc:v1:"
_AAD_PRIMARY = "KRISHNA:v1:"
_AAD_LEGACY = "PROJECT_YT:v1:"


def encrypt_bytes(data: bytes, context: str) -> bytes:
    nonce = secrets.token_bytes(12)
    aad = (_AAD_PRIMARY + context).encode("utf-8")
    return nonce + _aes.encrypt(nonce, data, aad)


def decrypt_bytes(blob: bytes, context: str) -> bytes:
    if len(blob) < 12 + 16:
        raise ValueError("Encrypted data is truncated.")
    nonce, ciphertext = blob[:12], blob[12:]
    try:
        return _aes.decrypt(nonce, ciphertext, (_AAD_PRIMARY + context).encode("utf-8"))
    except InvalidTag:
        # Backward compatibility for migrated PROJECT YT records.
        return _aes.decrypt(nonce, ciphertext, (_AAD_LEGACY + context).encode("utf-8"))


def encrypt_json(value, context: str) -> str:
    plain = json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return _PREFIX + base64.urlsafe_b64encode(encrypt_bytes(plain, context)).decode("ascii")


def decrypt_json(value: str, context: str):
    value = str(value)
    if not value.startswith(_PREFIX):
        # One-time backward compatibility for pre-encryption database rows.
        return json.loads(value)
    blob = base64.urlsafe_b64decode(value[len(_PREFIX):].encode("ascii"))
    return json.loads(decrypt_bytes(blob, context).decode("utf-8"))


def is_encrypted(value: str) -> bool:
    return str(value).startswith(_PREFIX)


_FILE_MAGIC = b"NDXENC1:"
_FILE_MAGIC_LEGACY = b"PYTENC1:"


def encrypt_file(data: bytes, context: str) -> bytes:
    return _FILE_MAGIC + encrypt_bytes(data, context)


def decrypt_file(blob: bytes, context: str) -> bytes:
    if blob.startswith(_FILE_MAGIC):
        return decrypt_bytes(blob[len(_FILE_MAGIC):], context)
    if blob.startswith(_FILE_MAGIC_LEGACY):
        return decrypt_bytes(blob[len(_FILE_MAGIC_LEGACY):], context)
    raise ValueError("File is not in the encrypted NDX PANEL format.")


def is_encrypted_file(blob: bytes) -> bool:
    return blob.startswith(_FILE_MAGIC) or blob.startswith(_FILE_MAGIC_LEGACY)
