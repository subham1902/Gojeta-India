from dataclasses import dataclass


@dataclass(frozen=True)
class Seeded:
    org_a: str
    org_b: str
    project_a: str
    project_b: str
    key_a_prefix: str
