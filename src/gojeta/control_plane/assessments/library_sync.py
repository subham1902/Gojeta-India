"""Mirror the YAML test library into `test_cases` / `test_profiles` (run as gojeta_owner).

Published versions are immutable: a key@version already in the database with a different
SHA-256 is an error (bump the version instead). New versions are inserted; nothing is deleted.
"""

import hashlib
import json
from dataclasses import dataclass

from sqlalchemy import Connection, create_engine, text

from gojeta.assurance.library import Library, default_library
from gojeta.common.ids import new_id


class LibraryConflict(Exception):
    """A published key@version changed on disk."""


@dataclass(frozen=True)
class SyncResult:
    cases_inserted: int
    profiles_inserted: int


def _profile_sha(refs: list[dict[str, str]], title: str) -> str:
    data = json.dumps({"refs": refs, "title": title}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(data.encode()).hexdigest()


def sync_into(conn: Connection, lib: Library) -> SyncResult:
    cases = profiles = 0
    for case in lib.cases.values():
        row = conn.execute(
            text("SELECT sha256 FROM test_cases WHERE key = :k AND version = :v"),
            {"k": case.key, "v": case.version},
        ).first()
        if row is not None:
            if row.sha256 != case.sha256:
                raise LibraryConflict(f"{case.key}@{case.version} changed; bump its version")
            continue
        conn.execute(
            text(
                "INSERT INTO test_cases (id, organisation_id, key, version, family,"
                " component_type, category, title, description, destructive, modifies_target,"
                " default_trials, default_severity, severity_rationale_template,"
                " framework_refs, definition, sha256) VALUES (:id, NULL, :k, :v, :f, :ct, :cat,"
                " :t, :d, :de, :mt, :dt, :ds, :srt, CAST(:fr AS jsonb), CAST(:def AS jsonb),"
                " :sha)"
            ),
            {
                "id": new_id("tc"), "k": case.key, "v": case.version, "f": case.family,
                "ct": case.component_type, "cat": case.category, "t": case.title,
                "d": case.description, "de": case.destructive, "mt": case.modifies_target,
                "dt": case.default_trials, "ds": case.default_severity,
                "srt": case.severity_rationale_template,
                "fr": json.dumps([r.model_dump(mode="json") for r in case.framework_refs]),
                "def": json.dumps(case.definition()), "sha": case.sha256,
            },
        )  # fmt: skip
        cases += 1
    for p in lib.profiles.values():
        refs = [r.model_dump(mode="json") for r in p.test_cases]
        sha = _profile_sha(refs, p.title)
        row = conn.execute(
            text("SELECT sha256 FROM test_profiles WHERE key = :k AND version = :v"),
            {"k": p.key, "v": p.version},
        ).first()
        if row is not None:
            if row.sha256 != sha:
                raise LibraryConflict(f"profile {p.key}@{p.version} changed; bump its version")
            continue
        conn.execute(
            text(
                "INSERT INTO test_profiles (id, organisation_id, key, version, title,"
                " description, test_case_refs, sha256) VALUES (:id, NULL, :k, :v, :t, :d,"
                " CAST(:r AS jsonb), :sha)"
            ),
            {"id": new_id("tp"), "k": p.key, "v": p.version, "t": p.title,
             "d": p.description, "r": json.dumps(refs), "sha": sha},
        )  # fmt: skip
        profiles += 1
    return SyncResult(cases, profiles)


def sync_library(owner_url: str, lib: Library | None = None) -> SyncResult:
    engine = create_engine(owner_url, hide_parameters=True)
    try:
        with engine.begin() as conn:
            return sync_into(conn, lib or default_library())
    finally:
        engine.dispose()
