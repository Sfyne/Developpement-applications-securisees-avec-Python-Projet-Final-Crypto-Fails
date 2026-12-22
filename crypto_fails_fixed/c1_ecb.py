"""C1 corrigée : AES-GCM protège et authentifie les données de l'image."""

from __future__ import annotations

import struct
from pathlib import Path

_WIDTH = 64
_HEIGHT = 64


def _synthetic_image() -> bytes:
    pixels = bytearray()
    for y in range(_HEIGHT - 1, -1, -1):
        for x in range(_WIDTH):
            value = 35 if 16 <= x < 48 and 16 <= y < 48 else 230
            pixels.append(value)
    return bytes(pixels)


def _bitmap_file(pixel_data: bytes) -> bytes:
    row_size = _WIDTH
    padding_per_row = (4 - row_size % 4) % 4
    expected_size = (row_size + padding_per_row) * _HEIGHT
    if len(pixel_data) != expected_size:
        raise ValueError("Pixel data has the wrong size for this image")
    palette = b"".join(bytes((value, value, value, 0)) for value in range(256))
    pixel_offset = 14 + 40 + len(palette)
    file_header = struct.pack("<2sIHHI", b"BM", pixel_offset + len(pixel_data), 0, 0, pixel_offset)
    dib_header = struct.pack("<IiiHHIIiiII", 40, _WIDTH, _HEIGHT, 1, 8, 0, len(pixel_data), 2835, 2835, 256, 0)
    return file_header + dib_header + palette + pixel_data


def _save_images(mode: str, images: dict[str, bytes]) -> dict[str, str]:
    root = Path(__file__).resolve().parents[1] / "artifacts" / mode
    root.mkdir(parents=True, exist_ok=True)
    paths: dict[str, str] = {}
    for name, pixels in images.items():
        filename = f"c1_{name}.bmp"
        (root / filename).write_bytes(_bitmap_file(pixels))
        paths[name] = f"artifacts/{mode}/{filename}"
    return paths


import hashlib
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def run() -> dict[str, object]:
    image = _synthetic_image()
    key = AESGCM.generate_key(bit_length=256)
    aead = AESGCM(key)
    nonce = os.urandom(12)
    aad = b"synthetic-image-v1"
    ciphertext_and_tag = aead.encrypt(nonce, image, aad)
    recovered = aead.decrypt(nonce, ciphertext_and_tag, aad)

    damaged = bytearray(ciphertext_and_tag)
    damaged[-1] ^= 1
    try:
        aead.decrypt(nonce, bytes(damaged), aad)
    except InvalidTag:
        tampering_rejected = True
    else:
        tampering_rejected = False

    encrypted_pixels = ciphertext_and_tag[: len(image)]
    paths = _save_images(
        "fixed",
        {"original": image, "gcm_encrypted_view": encrypted_pixels, "gcm_recovered": recovered},
    )
    return {
        "method": "AES-GCM",
        "roundtrip_sha256_matches": hashlib.sha256(recovered).digest() == hashlib.sha256(image).digest(),
        "tampering_rejected": tampering_rejected,
        "images": paths,
    }
