"""Modular SM8475 / yudi source patch registry for build-yudi-legacy-display-27.py.

Separates SoC-level (SM8475) and board-level (yudi) patch sets out of the main
build orchestrator so each subsystem can be reviewed, tested, and maintained
independently.
"""
from __future__ import annotations

from typing import Iterable, Tuple

PatchPair = Tuple[str, str]


def apply_replacements(text: str, replacements: Iterable[PatchPair], label: str) -> str:
    """Apply an ordered list of exact (old, new) single-occurrence replacements."""
    for idx, (old, new) in enumerate(replacements):
        if old not in text:
            snippet = old.splitlines()[0][:80] if old else "<empty>"
            raise RuntimeError(f"{label}: patch #{idx} target not found: {snippet!r}")
        text = text.replace(old, new, 1)
    return text
