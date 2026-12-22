"""C4 vulnérable : accepter des données signées sans vérifier leur signature."""

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def _accept_without_verification(message: bytes, signature: bytes, public_key: object) -> bytes:
    return message


def run() -> dict[str, object]:
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    original_message = b"Approve transfer of 10 credits to Alice"
    signature = private_key.sign(original_message)
    changed_message = b"Approve transfer of 1000 credits to Mallory"
    accepted_message = _accept_without_verification(changed_message, signature, public_key)
    return {
        "signature_created": bool(signature),
        "signature_checked_by_app": False,
        "original_message": original_message.decode("utf-8"),
        "changed_message": changed_message.decode("utf-8"),
        "changed_message_accepted": accepted_message == changed_message,
    }
