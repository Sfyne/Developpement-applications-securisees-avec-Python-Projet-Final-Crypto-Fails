"""C3 corrigée : dériver une clé distincte pour chaque utilisateur."""

from __future__ import annotations

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_ENV_KEY_NAME = "CRYPTO_FAILS_MASTER_KEY_HEX"


def _encrypt_note(key: bytes, note: str) -> tuple[bytes, bytes]:
    nonce = os.urandom(12)
    return nonce, AESGCM(key).encrypt(nonce, note.encode("utf-8"), None)


def _decrypt_note(key: bytes, nonce: bytes, ciphertext: bytes) -> str:
    return AESGCM(key).decrypt(nonce, ciphertext, None).decode("utf-8")


def derive_user_key(master_key: bytes, user_id: str) -> bytes:
    normalized_id = user_id.strip()
    if not normalized_id:
        raise ValueError("user_id must not be empty")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"crypto-fails/user-key/v1:" + normalized_id.encode("utf-8"),
    ).derive(master_key)


def _master_key() -> tuple[bytes, str]:
    configured = os.environ.get(_ENV_KEY_NAME)
    if configured is None:
        return AESGCM.generate_key(bit_length=256), "temporary key generated for this run"
    try:
        key = bytes.fromhex(configured)
    except ValueError as exc:
        raise ValueError(f"{_ENV_KEY_NAME} must contain hexadecimal text") from exc
    if len(key) < 32:
        raise ValueError(f"{_ENV_KEY_NAME} must decode to at least 32 bytes")
    return key, "environment variable"


def run() -> dict[str, object]:
    alice_note = "Alice: private sample note"
    bob_note = "Bob: private sample note"
    master_key, key_source = _master_key()
    alice_key = derive_user_key(master_key, "alice")
    bob_key = derive_user_key(master_key, "bob")
    alice_nonce, alice_ciphertext = _encrypt_note(alice_key, alice_note)
    bob_nonce, bob_ciphertext = _encrypt_note(bob_key, bob_note)
    own_note = _decrypt_note(alice_key, alice_nonce, alice_ciphertext)
    try:
        _decrypt_note(alice_key, bob_nonce, bob_ciphertext)
    except InvalidTag:
        cross_user_decryption_rejected = True
    else:
        cross_user_decryption_rejected = False
    return {
        "key_source": key_source,
        "alice_and_bob_have_distinct_keys": alice_key != bob_key,
        "alice_decrypts_her_note": own_note,
        "alice_cannot_decrypt_bobs_note": cross_user_decryption_rejected,
    }
