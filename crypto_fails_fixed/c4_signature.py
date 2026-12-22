"""C4 corrigée : vérifier les données signées avant de les accepter."""

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def _accept_if_signature_valid(message: bytes, signature: bytes, public_key: object) -> bool:
    try:
        public_key.verify(signature, message)
    except InvalidSignature:
        return False
    return True


def run() -> dict[str, object]:
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    original_message = b"Approve transfer of 10 credits to Alice"
    signature = private_key.sign(original_message)
    changed_message = b"Approve transfer of 1000 credits to Mallory"
    original_accepted = _accept_if_signature_valid(original_message, signature, public_key)
    changed_accepted = _accept_if_signature_valid(changed_message, signature, public_key)
    return {
        "signature_verified": True,
        "original_message_accepted": original_accepted,
        "changed_message_accepted": changed_accepted,
        "changed_message_rejected": not changed_accepted,
    }
