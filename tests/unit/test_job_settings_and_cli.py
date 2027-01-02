import base64

import pytest

from gojeta.cli import run_cli
from gojeta.common.config import WorkerSettings
from gojeta.common.jobs.grants import load_x25519_private_key, load_x25519_public_key
from gojeta.common.jobs.signing import load_private_key, parse_verify_keys

_WORKER_ENV = (
    "DATABASE_URL",
    "MIGRATION_DATABASE_URL",
    "DATABASE_ADMIN_URL",
    "GOJETA_ENV",
    "GOJETA_JOB_VERIFY_KEYS",
    "GOJETA_WORKER_JOB_PRIVATE_KEY",
    "REDIS_URL",
    "GOJETA_METRICS_PORT",
)


def test_worker_settings_never_read_a_dotenv_file(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    for name in _WORKER_ENV:
        monkeypatch.delenv(name, raising=False)
    # Every value only in ./.env, none in the environment: the worker must refuse to start.
    (tmp_path / ".env").write_text(
        "GOJETA_JOB_VERIFY_KEYS=k1=fromfile\n"
        "GOJETA_WORKER_JOB_PRIVATE_KEY=fromfilesecret\n"
        "REDIS_URL=redis://from-file:6379/0\n"
    )
    monkeypatch.chdir(tmp_path)
    with pytest.raises(ValueError):
        WorkerSettings()  # type: ignore[call-arg]


def test_worker_settings_take_the_environment_and_need_no_database(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    for name in _WORKER_ENV:
        monkeypatch.delenv(name, raising=False)
    (tmp_path / ".env").write_text(
        "REDIS_URL=redis://from-file:6379/0\nGOJETA_METRICS_PORT=1234\nGOJETA_ENV=live\n"
    )
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("GOJETA_JOB_VERIFY_KEYS", "k1=abc")
    monkeypatch.setenv("GOJETA_WORKER_JOB_PRIVATE_KEY", "zzsecretzz")
    s = WorkerSettings()  # type: ignore[call-arg]
    assert s.job_verify_keys.get_secret_value() == "k1=abc"
    assert s.worker_job_private_key.get_secret_value() == "zzsecretzz"
    assert s.redis_url == "redis://localhost:6379/0"  # not the .env value
    assert s.metrics_port == 9100
    assert s.env == "dev"
    assert "zzsecretzz" not in repr(s)


def test_worker_settings_require_keys(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("GOJETA_JOB_VERIFY_KEYS", raising=False)
    monkeypatch.delenv("GOJETA_WORKER_JOB_PRIVATE_KEY", raising=False)
    with pytest.raises(ValueError):
        WorkerSettings()  # type: ignore[call-arg]


def test_gen_job_keys_prints_parseable_keys_and_writes_nothing(
    capsys: pytest.CaptureFixture[str], tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    assert run_cli(["gen-job-keys"]) == 0
    out = capsys.readouterr().out
    assert list(tmp_path.iterdir()) == []
    lines = dict(line.split("=", 1) for line in out.splitlines() if line and line[0] != "#")
    assert set(lines) == {
        "GOJETA_JOB_SIGNING_KEY",
        "GOJETA_JOB_SIGNING_KEY_ID",
        "GOJETA_JOB_VERIFY_KEYS",
        "GOJETA_WORKER_JOB_PUBLIC_KEY",
        "GOJETA_WORKER_JOB_PRIVATE_KEY",
        "GOJETA_REPORT_SIGNING_KEY",
        "GOJETA_REPORT_SIGNING_KEY_ID",
    }
    load_private_key(lines["GOJETA_JOB_SIGNING_KEY"])
    load_private_key(lines["GOJETA_REPORT_SIGNING_KEY"])
    assert lines["GOJETA_REPORT_SIGNING_KEY"] != lines["GOJETA_JOB_SIGNING_KEY"]
    kid = lines["GOJETA_JOB_SIGNING_KEY_ID"]
    assert set(parse_verify_keys(lines["GOJETA_JOB_VERIFY_KEYS"])) == {kid}
    load_x25519_private_key(lines["GOJETA_WORKER_JOB_PRIVATE_KEY"])
    load_x25519_public_key(lines["GOJETA_WORKER_JOB_PUBLIC_KEY"])
    for v in lines.values():
        assert "=" not in v.split("=", 1)[-1] or v.startswith(kid)
    base64.urlsafe_b64decode(lines["GOJETA_JOB_SIGNING_KEY"] + "==")


def test_gen_job_keys_are_fresh_each_time(capsys: pytest.CaptureFixture[str]) -> None:
    run_cli(["gen-job-keys"])
    a = capsys.readouterr().out
    run_cli(["gen-job-keys"])
    assert a != capsys.readouterr().out
