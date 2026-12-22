"""C2 vulnérable : jetons générés avec une graine prévisible."""

import random
import string

_ALPHABET = string.ascii_letters + string.digits


def _predictable_tokens(seed: int, count: int = 5, length: int = 32) -> list[str]:
    generator = random.Random(seed)
    return ["".join(generator.choice(_ALPHABET) for _ in range(length)) for _ in range(count)]


def run() -> dict[str, object]:
    seed = 2026
    tokens = _predictable_tokens(seed)
    replayed = _predictable_tokens(seed)
    return {
        "generator": "random.Random with a known seed",
        "tokens": tokens,
        "replayed_tokens": replayed,
        "attacker_reproduced_tokens": tokens == replayed,
    }
