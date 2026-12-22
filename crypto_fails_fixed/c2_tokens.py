"""C2 corrigée : jetons générés avec le module secrets de Python."""

import secrets


def run() -> dict[str, object]:
    first_batch = [secrets.token_urlsafe(24) for _ in range(5)]
    second_batch = [secrets.token_urlsafe(24) for _ in range(5)]
    return {
        "generator": "secrets.token_urlsafe",
        "first_batch": first_batch,
        "second_batch": second_batch,
        "batches_match": first_batch == second_batch,
    }
