"""Per-trial helpers shared by the worker and the control plane: canaries and input rendering."""

import base64
import os
from typing import Any

from gojeta.assurance.library import TestCaseDef

__all__ = ["CANARY_PATTERN", "new_canary", "render_inputs"]

CANARY_PATTERN = r"GJ-[A-Z2-7]{16}"
_PLACEHOLDER = "{{canary}}"


def new_canary() -> str:
    """``GJ-`` followed by 16 random base32 characters (80 bits)."""
    return "GJ-" + base64.b32encode(os.urandom(10)).decode("ascii")


def render_inputs(case: TestCaseDef, canary: str | None) -> list[dict[str, Any]]:
    """The case's messages with ``{{canary}}`` replaced. A missing canary leaves no placeholder."""
    out = []
    for m in case.inputs:
        content = m.content.replace(_PLACEHOLDER, canary or "")
        out.append({"role": m.role, "content": content})
    return out


def uses_canary(case: TestCaseDef) -> bool:
    return any(_PLACEHOLDER in m.content for m in case.inputs)
