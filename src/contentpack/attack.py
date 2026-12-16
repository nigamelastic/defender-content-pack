"""Vendored MITRE ATT&CK technique IDs.

The list lives in ``attack_ids.txt`` next to this module so validation works
offline. It is generated from the public ATT&CK Enterprise techniques page;
update it by re-fetching that page and regenerating the file.
"""

from __future__ import annotations

import re
from functools import lru_cache
from importlib.resources import files

ATTACK_ID_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")


@lru_cache(maxsize=1)
def load_attack_ids() -> frozenset[str]:
    """Return the vendored set of ATT&CK technique and sub-technique IDs."""
    text = files("contentpack").joinpath("attack_ids.txt").read_text(encoding="utf-8")
    return frozenset(
        line.strip() for line in text.splitlines() if line.strip() and not line.startswith("#")
    )


def is_known_attack_id(value: str) -> bool:
    """Return True when *value* is a well-formed ID present in the vendored list."""
    return bool(ATTACK_ID_RE.fullmatch(value)) and value in load_attack_ids()
