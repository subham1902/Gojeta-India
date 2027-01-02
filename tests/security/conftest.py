from dataclasses import dataclass
from typing import Any  # noqa: F401

import pytest
from helpers import MintOrg
from identity_factory import iworld  # noqa: F401


@dataclass(frozen=True)
class Seeded:
    org_a: str
    org_b: str
    key_a_id: str
    key_a: str
    key_b: str


@pytest.fixture
def seeded(mint_org: MintOrg) -> Seeded:
    a, b = mint_org(), mint_org()
    return Seeded(a.org_id, b.org_id, a.key_id, a.key, b.key)
