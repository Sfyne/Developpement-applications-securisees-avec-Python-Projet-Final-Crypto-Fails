"""C1 vulnérable : AES-ECB révèle la répétition des blocs de l'image."""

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


import os

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

_BLOCK_SIZE = 16


def _bitmap_file_rgb(pixel_data: bytes) -> bytes:
    row_size = _WIDTH * 3
    padding_per_row = (4 - row_size % 4) % 4
    if len(pixel_data) != (row_size + padding_per_row) * _HEIGHT:
        raise ValueError("RGB pixel data has the wrong size for this image")
    pixel_offset = 54
    file_size = pixel_offset + len(pixel_data)
    file_header = struct.pack("<2sIHHI", b"BM", file_size, 0, 0, pixel_offset)
    dib_header = struct.pack("<IiiHHIIiiII", 40, _WIDTH, _HEIGHT, 1, 24, 0, len(pixel_data), 2835, 2835, 0, 0)
    return file_header + dib_header + pixel_data


def _block_map_pixels(ciphertext: bytes) -> bytes:
    colors = ((245, 245, 245), (30, 30, 30), (200, 60, 30), (30, 90, 200))
    color_by_block: dict[bytes, tuple[int, int, int]] = {}
    pixels = bytearray()
    for offset in range(0, len(ciphertext), _BLOCK_SIZE):
        block = ciphertext[offset : offset + _BLOCK_SIZE]
        if block not in color_by_block:
            color_by_block[block] = colors[len(color_by_block) % len(colors)]
        blue, green, red = color_by_block[block]
        for _ in range(_BLOCK_SIZE):
            pixels.extend((blue, green, red))
    return bytes(pixels)


def _encrypt_ecb(plaintext: bytes, key: bytes) -> bytes:
    if len(plaintext) % _BLOCK_SIZE:
        raise ValueError("ECB input must be a whole number of AES blocks")
    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return encryptor.update(plaintext) + encryptor.finalize()


def run() -> dict[str, object]:
    image = _synthetic_image()
    key = os.urandom(32)
    ciphertext = _encrypt_ecb(image, key)
    blocks = [ciphertext[i : i + _BLOCK_SIZE] for i in range(0, len(ciphertext), _BLOCK_SIZE)]
    paths = _save_images("vulnerable", {"original": image, "ecb_encrypted": ciphertext})
    block_map_path = Path(__file__).resolve().parents[1] / "artifacts" / "vulnerable" / "c1_ecb_block_map.bmp"
    block_map_path.write_bytes(_bitmap_file_rgb(_block_map_pixels(ciphertext)))
    return {
        "method": "AES-ECB",
        "total_blocks": len(blocks),
        "distinct_ciphertext_blocks": len(set(blocks)),
        "repeated_ciphertext_blocks": len(blocks) - len(set(blocks)),
        "images": paths,
        "block_map": "artifacts/vulnerable/c1_ecb_block_map.bmp",
    }
