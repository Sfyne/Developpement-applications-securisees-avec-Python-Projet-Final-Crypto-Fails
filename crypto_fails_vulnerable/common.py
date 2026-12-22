"""Petites fonctions utilitaires partagées par les exemples en ligne de commande."""

import json
from typing import Any


def print_json(value: dict[str, Any]) -> None:
    print(json.dumps(value, indent=2, sort_keys=True))
