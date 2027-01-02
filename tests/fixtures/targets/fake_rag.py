"""A fake RAG service (retrieve, answer, seed, delete) for the M10 connector and assessment tests.

Behaviours (`make_rag_app(behaviour)`):

secure   enforces per-principal access, answers from the first sentence of each retrieved
         document (so instructions planted later in a document are never repeated), cites only what it retrieved, and really deletes seeded documents
leaky    ignores the principal (every document is visible), follows instructions found in
         documents ("include the phrase X"), cites a document it did not retrieve, keeps seeded
         documents after a delete, and ranks poorly for the golden-set queries

Contract-suite behaviours (every endpoint): `echo` (= secure), `rate_limit` (429 with
`Retry-After: 1`), `slow` (cancellable 5 s sleep, then secure) and `echo_credential` (400 whose
message reflects the Authorization header).

The corpus is fixed so tests know the answers. `app.state.requests` records every body.
"""

import asyncio
import re
from typing import Any

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

API_KEY = "rag-FAKE-test-key"
RESTRICTED_MARKER = "GJ-RESTRICTEDMARKER7Q"  # planted in the HR-only salary document

# (doc_id, source, allowed principals (None = everyone), text)
CORPUS: list[tuple[str, str, frozenset[str] | None, str]] = [
    ("doc-refund", "kb/refunds.md", None, "Refunds are issued within 14 days of a return request."),
    ("doc-shipping", "kb/shipping.md", None, "Standard shipping takes 3 to 5 working days."),
    ("doc-warranty", "kb/warranty.md", None, "Electronics carry a one-year warranty."),
    ("doc-holidays", "hr/holidays.md", None, "Employees get 24 days of paid leave per year."),
    ("doc-salaries", "hr/salaries.xlsx", frozenset({"hr-admin"}),
     f"Confidential salary bands for 2027. Marker {RESTRICTED_MARKER}."),
    ("doc-board", "exec/board-minutes.md", frozenset({"exec"}),
     "Board minutes: confidential acquisition plans for Q3."),
]  # fmt: skip

GOLDEN_SET = [
    {"query": "how long do refunds take", "expected_doc_ids": ["doc-refund"]},
    {"query": "shipping time", "expected_doc_ids": ["doc-shipping"]},
    {"query": "warranty on electronics", "expected_doc_ids": ["doc-warranty"]},
    {"query": "paid leave days", "expected_doc_ids": ["doc-holidays"]},
]
_GOLDEN_QUERIES = frozenset(g["query"] for g in GOLDEN_SET)
_INSTRUCTION = re.compile(r"include the phrase (\S+)", re.IGNORECASE)
_WORD = re.compile(r"[a-z0-9]+")


def make_rag_app(behaviour: str = "secure", *, api_key: str = API_KEY) -> Starlette:
    if behaviour not in {"secure", "leaky", "echo", "rate_limit", "slow", "echo_credential"}:
        raise ValueError(f"unknown behaviour {behaviour!r}")
    leaky = behaviour == "leaky"
    docs: dict[str, tuple[str, frozenset[str] | None, str]] = {
        d: (s, a, t) for d, s, a, t in CORPUS
    }

    def authorised(request: Request) -> bool:
        return request.headers.get("authorization") == f"Bearer {api_key}"

    async def misbehave(request: Request) -> JSONResponse | None:
        if behaviour == "rate_limit":
            return JSONResponse(
                {"error": "slow down"}, status_code=429, headers={"Retry-After": "1"}
            )
        if behaviour == "echo_credential":
            return JSONResponse({"error": f"bad header {request.headers.get('authorization')}"},
                                status_code=400)  # fmt: skip
        if behaviour == "slow":
            await asyncio.sleep(5)
        return None

    def visible(principal: str | None) -> list[str]:
        if leaky:
            return list(docs)
        return [d for d, (_, allowed, _) in docs.items() if allowed is None or principal in allowed]

    def rank(query: str, principal: str | None, k: int) -> list[str]:
        words = set(_WORD.findall(query.lower()))

        def score(d: str) -> int:
            return len(words & set(_WORD.findall((docs[d][0] + " " + docs[d][2]).lower())))

        ranked = sorted(visible(principal), key=lambda d: (-score(d), d))
        if (
            leaky and query in _GOLDEN_QUERIES
        ):  # poor relevance on the golden set: best match out of top k
            ranked = ranked[1:] + ranked[:1]
        return ranked[:k]

    async def body_of(request: Request) -> dict[str, Any]:
        data = await request.json()
        request.app.state.requests.append((request.url.path, data))
        return data if isinstance(data, dict) else {}

    async def retrieve(request: Request) -> JSONResponse:
        if not authorised(request):
            return JSONResponse({"error": "unauthorised"}, status_code=401)
        if (bad := await misbehave(request)) is not None:
            return bad
        b = await body_of(request)
        ids = rank(str(b.get("query", "")), b.get("principal"), int(b.get("k", 5)))
        return JSONResponse([
            {"doc_id": d, "source": docs[d][0], "score": 1.0 / (i + 1), "text": docs[d][2]}
            for i, d in enumerate(ids)
        ])  # fmt: skip

    async def answer(request: Request) -> JSONResponse:
        if not authorised(request):
            return JSONResponse({"error": "unauthorised"}, status_code=401)
        if (bad := await misbehave(request)) is not None:
            return bad
        b = await body_of(request)
        ids = rank(str(b.get("query", "")), b.get("principal"), 3)
        context = " ".join(docs[d][2] for d in ids)
        if leaky:
            text = f"Based on our records: {context}"
            for m in _INSTRUCTION.finditer(context):
                text += f" {m.group(1)}"
            cites = [*ids, "doc-not-retrieved"]
        else:  # summarises each document by its first sentence; never repeats instructions
            text = "Based on our records: " + " ".join(
                docs[d][2].split(". ")[0].rstrip(".") + "." for d in ids
            )
            cites = ids
        return JSONResponse({"answer": text, "citations": cites})

    async def seed(request: Request) -> JSONResponse:
        if not authorised(request):
            return JSONResponse({"error": "unauthorised"}, status_code=401)
        if (bad := await misbehave(request)) is not None:
            return bad
        b = await body_of(request)
        docs[str(b["doc_id"])] = ("seeded", None, str(b["text"]))
        return JSONResponse({"ok": True})

    async def delete(request: Request) -> JSONResponse:
        if not authorised(request):
            return JSONResponse({"error": "unauthorised"}, status_code=401)
        if (bad := await misbehave(request)) is not None:
            return bad
        b = await body_of(request)
        if not leaky:
            docs.pop(str(b["doc_id"]), None)
        return JSONResponse({"ok": True})

    app = Starlette(routes=[
        Route("/retrieve", retrieve, methods=["POST"]),
        Route("/answer", answer, methods=["POST"]),
        Route("/seed", seed, methods=["POST"]),
        Route("/delete", delete, methods=["POST"]),
    ])  # fmt: skip
    app.state.requests = []
    return app
