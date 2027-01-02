"""Timed backup-and-restore drill (M9 runbook rehearsal).

Dumps the database with pg_dump (custom format), restores it into a fresh scratch database,
compares per-table row counts, re-hashes every evidence object the restored rows point to, reports the timings, then drops the
scratch database. It never touches the source database beyond reading it.

    set -a; . ./.env; set +a
    python scripts/restore_drill.py            # uses DATABASE_ADMIN_URL

Use client tools of the server's major version: a newer pg_dump writes settings (such as
`transaction_timeout` in 17) that an older server rejects on restore. Set GOJETA_PG_BIN to the
directory holding the matching pg_dump and pg_restore (e.g. /usr/lib/postgresql/16/bin).

This is a local rehearsal. The real drill (managed Postgres point-in-time recovery and
object storage) runs on the chosen cloud and is still owed (docs/operations/backup-restore.md).
"""

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url


def _pg(tool: str) -> str:
    """The client tool, from GOJETA_PG_BIN when set (see the module docstring)."""
    bin_dir = os.environ.get("GOJETA_PG_BIN")
    return str(Path(bin_dir) / tool) if bin_dir else tool


def _libpq(url: str) -> tuple[str, dict[str, str]]:
    """Return a libpq URL without the password, plus an environment carrying it (PGPASSWORD)."""
    u = make_url(url).set(drivername="postgresql")
    env = {**os.environ, "PGPASSWORD": u.password or ""}
    return u.set(password=None).render_as_string(hide_password=False), env


def _counts(url: str) -> dict[str, int]:
    engine = create_engine(url)
    try:
        with engine.connect() as c:
            tables = [r[0] for r in c.execute(text(
                "SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename"))]  # fmt: skip
            return {
                t: int(c.execute(text(f'SELECT count(*) FROM "{t}"')).scalar_one()) for t in tables
            }
    finally:
        engine.dispose()


def _verify_objects(url: str, object_root: Path) -> tuple[int, list[str]]:
    """Re-hash every evidence object recorded in the (restored) database against its row."""
    engine = create_engine(url)
    try:
        with engine.connect() as c:
            rows = c.execute(text("SELECT id, storage_key, sha256 FROM evidence_artifacts")).all()
    finally:
        engine.dispose()
    bad = []
    for evd, key, sha in rows:
        path = object_root / key
        if not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest() != sha:
            bad.append(evd)
    return len(rows), bad


def main() -> int:
    admin = os.environ.get("DATABASE_ADMIN_URL")
    if not admin:
        print("DATABASE_ADMIN_URL is not set", file=sys.stderr)
        return 2
    src_url = make_url(admin)
    scratch = f"{src_url.database}_restore_drill_{int(time.time())}"
    src, env = _libpq(admin)
    report: dict[str, object] = {"source_database": src_url.database, "scratch_database": scratch}
    with tempfile.TemporaryDirectory() as tmp:
        dump = Path(tmp) / "gojeta.dump"
        t0 = time.monotonic()
        subprocess.run([_pg("pg_dump"), "--format=custom", "--no-owner", "--file", str(dump), src],
                       check=True, env=env)  # fmt: skip
        t1 = time.monotonic()
        admin_engine = create_engine(admin, isolation_level="AUTOCOMMIT")
        with admin_engine.connect() as c:
            c.execute(text(f'CREATE DATABASE "{scratch}"'))
        scratch_url = src_url.set(database=scratch).render_as_string(hide_password=False)
        dst, _ = _libpq(scratch_url)
        try:
            subprocess.run([_pg("pg_restore"), "--no-owner", "--exit-on-error", "--dbname", dst, str(dump)],
                           check=True, env=env)  # fmt: skip
            t2 = time.monotonic()
            before, after = _counts(admin), _counts(scratch_url)
            mismatched = sorted(t for t in before if before[t] != after.get(t))
            root = Path(os.environ.get("GOJETA_OBJECT_STORE_PATH", ".data/objects"))
            objects_checked, objects_bad = _verify_objects(scratch_url, root)
        finally:
            with admin_engine.connect() as c:
                c.execute(text(f'DROP DATABASE IF EXISTS "{scratch}" WITH (FORCE)'))
            admin_engine.dispose()
        report.update({
            "dump_bytes": dump.stat().st_size,
            "dump_seconds": round(t1 - t0, 2),
            "restore_seconds": round(t2 - t1, 2),
            "total_seconds": round(t2 - t0, 2),
            "tables": len(before),
            "rows": sum(before.values()),
            "tables_with_mismatched_counts": mismatched,
            "evidence_objects_checked": objects_checked,
            "evidence_objects_failed": objects_bad,
            "result": "PASS" if not mismatched and not objects_bad else "FAIL",
        })  # fmt: skip
    print(json.dumps(report, indent=2))
    return 0 if report["result"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
