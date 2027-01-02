"""Object storage for evidence (G-ADR-028 §1).

``LocalObjectStore`` is for development and tests only: it refuses ``GOJETA_ENV=live``.
``S3ObjectStore`` speaks the S3 API (AWS S3 or MinIO); boto3 is imported lazily so the
control plane does not need it unless S3 is configured. Keys are built by Gojeta, never by a
caller, and are checked against a strict pattern before use.
"""

import re
from pathlib import Path
from typing import Protocol

from gojeta.common.config import Settings

__all__ = ["LocalObjectStore", "ObjectStore", "S3ObjectStore", "object_store_from_settings"]

_KEY = re.compile(r"^[a-z0-9_]+(?:/[A-Za-z0-9_.-]+)+$")


def _check(key: str) -> str:
    if not _KEY.match(key) or ".." in key:
        raise ValueError("invalid object key")
    return key


class ObjectStore(Protocol):
    def put(self, key: str, data: bytes, content_type: str) -> None: ...
    def get(self, key: str) -> bytes: ...


class LocalObjectStore:
    def __init__(self, root: str | Path) -> None:
        self.root = Path(root)

    def _path(self, key: str) -> Path:
        return self.root / _check(key)

    def put(self, key: str, data: bytes, content_type: str) -> None:
        p = self._path(key)
        if p.exists():
            raise FileExistsError("evidence objects are write-once")
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(p.suffix + ".tmp")
        tmp.write_bytes(data)
        tmp.replace(p)

    def get(self, key: str) -> bytes:
        return self._path(key).read_bytes()


class S3ObjectStore:  # pragma: no cover - exercised against MinIO in Compose, not in unit CI
    def __init__(self, bucket: str, *, endpoint_url: str | None, region: str) -> None:
        import boto3  # type: ignore[import-untyped]

        self.bucket = bucket
        self._s3 = boto3.client("s3", endpoint_url=endpoint_url, region_name=region)

    def put(self, key: str, data: bytes, content_type: str) -> None:
        self._s3.put_object(
            Bucket=self.bucket, Key=_check(key), Body=data, ContentType=content_type,
            IfNoneMatch="*",
        )  # fmt: skip

    def get(self, key: str) -> bytes:
        obj = self._s3.get_object(Bucket=self.bucket, Key=_check(key))
        return bytes(obj["Body"].read())


def object_store_from_settings(settings: Settings) -> ObjectStore:
    if settings.object_store == "s3":
        return S3ObjectStore(
            settings.s3_bucket, endpoint_url=settings.s3_endpoint_url, region=settings.s3_region
        )
    if settings.env == "live":
        raise RuntimeError("LocalObjectStore is for development only; set GOJETA_OBJECT_STORE=s3")
    return LocalObjectStore(settings.object_store_path)
