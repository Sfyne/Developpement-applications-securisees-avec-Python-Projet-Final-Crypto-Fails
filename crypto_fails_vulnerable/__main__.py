"""Point d'entrée en ligne de commande du paquet vulnérable du projet 2."""

from __future__ import annotations

import argparse

from . import c1_ecb, c2_tokens, c3_keys, c4_signature
from .common import print_json

_CASES = {
    "c1": c1_ecb.run,
    "c2": c2_tokens.run,
    "c3": c3_keys.run,
    "c4": c4_signature.run,
}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run one vulnerable cryptography example.")
    parser.add_argument("case", choices=tuple(_CASES), help="choose c1, c2, c3, or c4")
    args = parser.parse_args()
    print_json({args.case: _CASES[args.case]()})
