"""API-layer idempotency: claim before the request transaction, store the response inside it."""

from collections.abc import Callable, Iterator
from typing import Annotated, Any

from fastapi import Depends, Header, Request
from fastapi.responses import JSONResponse
from sqlalchemy import Connection

from gojeta.api.deps import get_context, raw_body
from gojeta.control_plane.context import RequestContext
from gojeta.control_plane.idempotency.service import Claim, claim, complete, release


def get_claim(
    request: Request,
    ctx: Annotated[RequestContext, Depends(get_context)],
    raw: Annotated[bytes, Depends(raw_body)],
    idempotency_key: Annotated[
        str | None,
        Header(
            alias="Idempotency-Key",
            description="Required (1-128 chars). Same key and body replays the stored response.",
        ),
    ] = None,
) -> Iterator[Claim]:
    """Claim the key (own committed transaction), yield it, release it on any failure.

    Authentication only: routes must also declare their scope dependency BEFORE this one.
    Must be listed before `Tx` in a route so the claim commits before Tx checks out a
    connection, and Tx (commit) is torn down first.
    """
    claimed = claim(
        None, ctx, key=idempotency_key, method=request.method, path=request.url.path, body=raw
    )
    try:
        yield claimed
    except BaseException:
        release(None, claimed)
        raise


Idem = Annotated[Claim, Depends(get_claim, scope="function")]


def run_once(
    conn: Connection,
    claimed: Claim,
    handler: Callable[[], tuple[int, dict[str, Any]]],
    store: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
) -> dict[str, Any] | JSONResponse:
    """Replay the stored response, or run `handler`, store its result and return its body.

    `store` transforms only what is persisted for later replays (e.g. to drop a one-time
    secret); the first response is returned untransformed.
    """
    if claimed.replay is not None:
        status, body = claimed.replay
        return JSONResponse(body, status_code=status, headers={"Idempotent-Replayed": "true"})
    status, body = handler()
    complete(conn, claimed, status, store(body) if store else body)
    return body
