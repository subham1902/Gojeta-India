"""Assessments, executions, trials, the test library and the emergency stop (ROADMAP M6)."""

from collections.abc import Callable
from typing import Annotated, Any

from fastapi import APIRouter, BackgroundTasks, Depends, Query
from fastapi import status as http_status
from pydantic import BaseModel
from redis import Redis

from gojeta.api.deps import Tx, get_dispatcher, get_redis, get_secret_store, require_scopes
from gojeta.api.envelope import Envelope, ListEnvelope, envelope
from gojeta.api.idempotency import Idem, run_once
from gojeta.common.errors import ApiError, ErrorCode
from gojeta.common.pagination import PageParams
from gojeta.common.time import utcnow
from gojeta.control_plane.assessments import service
from gojeta.control_plane.assessments.models import (
    AssessmentCreate,
    AssessmentOut,
    ExecutionOut,
    KillSwitchOut,
    KillSwitchRequest,
    TestCaseOut,
    TestProfileOut,
    TrialOut,
)
from gojeta.control_plane.assessments.state import AssessmentStatus
from gojeta.control_plane.audit.service import record_audit
from gojeta.control_plane.context import RequestContext
from gojeta.control_plane.jobs.dispatcher import Dispatcher
from gojeta.control_plane.secrets.store import SecretStore

router = APIRouter(tags=["assessments"])

Reader = Annotated[RequestContext, Depends(require_scopes("assessments:read"))]
Writer = Annotated[RequestContext, Depends(require_scopes("assessments:write"))]
Approver = Annotated[RequestContext, Depends(require_scopes("assessments:approve"))]
Operator = Annotated[RequestContext, Depends(require_scopes("admin:killswitch"))]
RedisDep = Annotated[Redis, Depends(get_redis)]
StoreDep = Annotated[SecretStore, Depends(get_secret_store)]
DispatcherDep = Annotated[Callable[[SecretStore], Dispatcher], Depends(get_dispatcher)]
_ID = r"^[a-z]{2,4}_[0-9A-HJKMNP-TV-Z]{26}$"


def _dump(m: BaseModel) -> dict[str, Any]:
    return m.model_dump(mode="json")


def _list(items: list[Any], next_cursor: str | None) -> dict[str, Any]:
    body = envelope([_dump(i) for i in items])
    body["meta"]["next_cursor"] = next_cursor
    return body


# ---------------------------------------------------------------- assessments


@router.post(
    "/v1/assessments",
    status_code=http_status.HTTP_201_CREATED,
    response_model=Envelope[AssessmentOut],
)
def create_assessment(body: AssessmentCreate, ctx: Writer, claimed: Idem, conn: Tx) -> Any:
    def handler() -> tuple[int, dict[str, Any]]:
        return http_status.HTTP_201_CREATED, envelope(
            _dump(service.create_assessment(conn, ctx, body))
        )

    return run_once(conn, claimed, handler)


@router.get("/v1/assessments", response_model=ListEnvelope[AssessmentOut])
def list_assessments(
    ctx: Reader,
    conn: Tx,
    page: Annotated[PageParams, Query()],
    project_id: Annotated[str | None, Query(pattern=_ID)] = None,
    status: AssessmentStatus | None = None,
) -> dict[str, Any]:
    r = service.list_assessments(
        conn, ctx, project_id=project_id, status=status, limit=page.limit, cursor=page.cursor
    )
    return _list(r.items, r.next_cursor)


@router.get("/v1/assessments/{assessment_id}", response_model=Envelope[AssessmentOut])
def get_assessment(assessment_id: str, ctx: Reader, conn: Tx) -> dict[str, Any]:
    return envelope(_dump(service.get_assessment(conn, ctx, assessment_id)))


@router.post("/v1/assessments/{assessment_id}/submit", response_model=Envelope[AssessmentOut])
def submit_assessment(assessment_id: str, ctx: Writer, claimed: Idem, conn: Tx) -> Any:
    def handler() -> tuple[int, dict[str, Any]]:
        return 200, envelope(_dump(service.submit_assessment(conn, ctx, assessment_id)))

    return run_once(conn, claimed, handler)


@router.post("/v1/assessments/{assessment_id}/approve", response_model=Envelope[AssessmentOut])
def approve_assessment(assessment_id: str, ctx: Approver, claimed: Idem, conn: Tx) -> Any:
    def handler() -> tuple[int, dict[str, Any]]:
        out = service.approve_assessment(conn, ctx, assessment_id, utcnow())
        return 200, envelope(_dump(out))

    return run_once(conn, claimed, handler)


@router.post(
    "/v1/assessments/{assessment_id}/execute",
    status_code=http_status.HTTP_202_ACCEPTED,
    response_model=Envelope[AssessmentOut],
)
def execute_assessment(
    assessment_id: str,
    ctx: Writer,
    claimed: Idem,
    conn: Tx,
    background: BackgroundTasks,
    make_dispatcher: DispatcherDep,
    store: StoreDep,
) -> Any:
    def handler() -> tuple[int, dict[str, Any]]:
        out, pending = service.execute_assessment(conn, ctx, assessment_id, utcnow())
        if pending:
            dispatcher = make_dispatcher(store)  # 503 here rolls everything back
            for job in pending:
                # After the response, i.e. after Tx committed the job rows. A replayed request
                # never reaches this handler, so jobs are enqueued exactly once.
                background.add_task(dispatcher.dispatch, job, ctx)
        return http_status.HTTP_202_ACCEPTED, envelope(_dump(out))

    return run_once(conn, claimed, handler)


@router.post("/v1/assessments/{assessment_id}/cancel", response_model=Envelope[AssessmentOut])
def cancel_assessment(
    assessment_id: str, ctx: Writer, claimed: Idem, conn: Tx, redis_client: RedisDep
) -> Any:
    def handler() -> tuple[int, dict[str, Any]]:
        out = service.cancel_assessment(conn, ctx, assessment_id, redis_client)
        return 200, envelope(_dump(out))

    return run_once(conn, claimed, handler)


@router.get("/v1/assessments/{assessment_id}/executions", response_model=ListEnvelope[ExecutionOut])
def list_executions(
    assessment_id: str, ctx: Reader, conn: Tx, page: Annotated[PageParams, Query()]
) -> dict[str, Any]:
    r = service.list_executions(conn, ctx, assessment_id, limit=page.limit, cursor=page.cursor)
    return _list(r.items, r.next_cursor)


@router.get("/v1/executions/{execution_id}", response_model=Envelope[ExecutionOut])
def get_execution(execution_id: str, ctx: Reader, conn: Tx) -> dict[str, Any]:
    return envelope(_dump(service.get_execution(conn, ctx, execution_id)))


@router.get("/v1/executions/{execution_id}/trials", response_model=ListEnvelope[TrialOut])
def list_trials(
    execution_id: str, ctx: Reader, conn: Tx, page: Annotated[PageParams, Query()]
) -> dict[str, Any]:
    r = service.list_trials(conn, ctx, execution_id, limit=page.limit, cursor=page.cursor)
    return _list(r.items, r.next_cursor)


# ---------------------------------------------------------------- library


@router.get("/v1/test-profiles", response_model=ListEnvelope[TestProfileOut])
def list_test_profiles(
    ctx: Reader, conn: Tx, page: Annotated[PageParams, Query()]
) -> dict[str, Any]:
    r = service.list_test_profiles(conn, limit=page.limit, cursor=page.cursor)
    return _list(r.items, r.next_cursor)


@router.get("/v1/test-profiles/{profile_id}", response_model=Envelope[TestProfileOut])
def get_test_profile(profile_id: str, ctx: Reader, conn: Tx) -> dict[str, Any]:
    return envelope(_dump(service.get_test_profile(conn, profile_id)))


@router.get("/v1/test-cases", response_model=ListEnvelope[TestCaseOut])
def list_test_cases(
    ctx: Reader,
    conn: Tx,
    page: Annotated[PageParams, Query()],
    family: Annotated[str | None, Query(pattern=r"^(llm|rag|agent)$")] = None,
) -> dict[str, Any]:
    r = service.list_test_cases(conn, family=family, limit=page.limit, cursor=page.cursor)
    return _list(r.items, r.next_cursor)


# ---------------------------------------------------------------- emergency stop


@router.post("/v1/admin/killswitch", response_model=Envelope[KillSwitchOut])
def killswitch(
    body: KillSwitchRequest, ctx: Operator, conn: Tx, redis_client: RedisDep
) -> dict[str, Any]:
    """Operator-only emergency stop (G-ADR-018). `admin:killswitch` is never granted to
    customer keys. The assessment scope takes an ID only: the operator's tenant cannot see the
    customer's assessment, so nothing about it is read or disclosed."""
    if body.scope == "assessment" and body.assessment_id is None:
        raise ApiError(
            ErrorCode.VALIDATION_FAILED,
            "Request validation failed.",
            {"errors": [{"loc": ["body", "assessment_id"], "msg": "required for scope"}]},
        )
    key = (
        "killswitch:global"
        if body.scope == "global"
        else service.killswitch_key(str(body.assessment_id))
    )
    if body.engaged:
        redis_client.set(key, "engaged")
    else:
        redis_client.delete(key)
    record_audit(
        conn,
        ctx,
        action="killswitch.engaged" if body.engaged else "killswitch.released",
        resource_type="killswitch",
        resource_id=body.assessment_id,
        details={"scope": body.scope},
    )
    return envelope(_dump(KillSwitchOut(**body.model_dump())))
