"""C3 vulnérable : une clé codée en dur et partagée par tous les utilisateurs."""

import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_INSECURE_SHARED_KEY = b"0123456789abcdef0123456789abcdef"


def _encrypt_note(key: bytes, note: str) -> tuple[bytes, bytes]:
    nonce = os.urandom(12)
    return nonce, AESGCM(key).encrypt(nonce, note.encode("utf-8"), None)


def _decrypt_note(key: bytes, nonce: bytes, ciphertext: bytes) -> str:
    return AESGCM(key).decrypt(nonce, ciphertext, None).decode("utf-8")


def run() -> dict[str, object]:
    alice_note = "Alice: private sample note"
    bob_note = "Bob: private sample note"
    alice_nonce, alice_ciphertext = _encrypt_note(_INSECURE_SHARED_KEY, alice_note)
    bob_nonce, bob_ciphertext = _encrypt_note(_INSECURE_SHARED_KEY, bob_note)
    alice_reads_bob = _decrypt_note(_INSECURE_SHARED_KEY, bob_nonce, bob_ciphertext)
    return {
        "hard_coded_key_hex": _INSECURE_SHARED_KEY.hex(),
        "same_key_used_for_all_users": True,
        "alice_decrypts_her_note": _decrypt_note(_INSECURE_SHARED_KEY, alice_nonce, alice_ciphertext),
        "alice_decrypts_bobs_note": alice_reads_bob,
    }
