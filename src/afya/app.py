"""FHIR R4 REST API (JSON), attachments and audit endpoints."""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from typing import Any

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse
from sqlalchemy import text

from . import fhir
from .auth import Authenticator, AuthError
from .config import Settings, get_settings
from .crypto import BlindIndex, Sealer
from .db import make_engine, make_sessionmaker
from .service import Conflict, Denied, NotFound, Records, RequestContext
from .storage import MemoryStore, ObjectStore, S3Store

FHIR_JSON = "application/fhir+json"
MAX_BODY = 1024 * 1024  # FHIR resources; attachments have their own limit
log = logging.getLogger("afya")
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
    "X-Frame-Options": "DENY",
}


class FhirResponse(JSONResponse):
    media_type = FHIR_JSON


def _error(status: int, message: str, code: str) -> FhirResponse:
    return FhirResponse(fhir.outcome(message, code), status_code=status)


def create_app(
    settings: Settings | None = None,
    authenticator: Authenticator | None = None,
    store: ObjectStore | None = None,
    create_tables: bool = False,
) -> FastAPI:
    settings = settings or get_settings()
    engine = make_engine(settings.database_url)
    if create_tables:
        from .db import Base

        Base.metadata.create_all(engine)
    if store is None:
        if settings.s3_endpoint or settings.env == "production":
            store = S3Store(settings.s3_bucket, settings.s3_region, settings.s3_endpoint, settings.s3_create_bucket)
        else:
            store = MemoryStore()  # development without an object store
    records = Records(
        make_sessionmaker(engine),
        Sealer.from_spec(settings.data_keys),
        BlindIndex(settings.index_key),
        store,
        settings.public_base_url.rstrip("/"),
    )
    auth = authenticator or Authenticator.from_jwks(settings.oidc_issuer, settings.oidc_audience, settings.jwks_url)

    app = FastAPI(
        title="AfyaRecords",
        version="0.1.0",
        docs_url=None if settings.env == "production" else "/docs",
        redoc_url=None,
        openapi_url=None if settings.env == "production" else "/openapi.json",
    )
    app.state.records = records
    app.state.engine = engine

    @app.middleware("http")
    async def security_headers(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        length = request.headers.get("content-length")
        limit = settings.max_attachment_bytes + 1024 if request.url.path.startswith("/attachments") else MAX_BODY
        if length and length.isdigit() and int(length) > limit:
            return _error(413, "request body too large", "too-costly")
        response = await call_next(request)
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        return response

    @app.exception_handler(AuthError)
    async def _auth(_: Request, err: AuthError) -> Response:
        r = _error(err.status, str(err), "login" if err.status == 401 else "forbidden")
        if err.status == 401:
            r.headers["WWW-Authenticate"] = 'Bearer realm="afya"'
        return r

    @app.exception_handler(Denied)
    async def _denied(_: Request, err: Denied) -> Response:
        return _error(err.status, str(err), "forbidden")

    @app.exception_handler(NotFound)
    async def _nf(_: Request, err: NotFound) -> Response:
        return _error(404, str(err), "not-found")

    @app.exception_handler(Conflict)
    async def _conflict(_: Request, err: Conflict) -> Response:
        return _error(err.status, str(err), "conflict")

    @app.exception_handler(fhir.FhirError)
    async def _invalid(_: Request, err: fhir.FhirError) -> Response:
        return _error(err.status, str(err), err.code)

    @app.exception_handler(Exception)
    async def _unexpected(_: Request, err: Exception) -> Response:
        # Never echo internals (or patient data inside them) to the client.
        log.exception("unhandled error: %s", type(err).__name__)
        return _error(500, "internal error", "exception")

    def ctx(request: Request) -> RequestContext:
        principal = auth.authenticate(request.headers.get("authorization"), request.headers.get("x-facility"))
        return RequestContext(
            principal=principal,
            source_ip=request.client.host if request.client else None,
            break_glass_reason=request.headers.get("x-break-glass-reason"),
        )

    async def json_body(request: Request) -> Any:
        ctype = request.headers.get("content-type", "").split(";")[0].strip()
        if ctype not in (FHIR_JSON, "application/json"):
            raise fhir.FhirError("send application/fhir+json", 415, "not-supported")
        try:
            return await request.json()
        except ValueError as err:
            raise fhir.FhirError("body is not valid JSON", 400, "structure") from err

    def with_meta(resource: dict[str, Any], status: int = 200) -> FhirResponse:
        r = FhirResponse(resource, status_code=status)
        r.headers["ETag"] = f'W/"{resource["meta"]["versionId"]}"'
        r.headers["Last-Modified"] = resource["meta"]["lastUpdated"]
        return r

    # --- service endpoints (no auth) ---------------------------------------------------------

    @app.get("/healthz", include_in_schema=False)
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz", include_in_schema=False)
    def readyz() -> Response:
        try:
            with engine.connect() as c:
                c.execute(text("SELECT 1"))
        except Exception:
            return JSONResponse({"status": "database unavailable"}, status_code=503)
        if not store.ready():
            return JSONResponse({"status": "object store unavailable"}, status_code=503)
        return JSONResponse({"status": "ready"})

    @app.get("/fhir/metadata")
    def metadata() -> FhirResponse:
        return FhirResponse(fhir.capability_statement(records.base_url))

    # --- audit -------------------------------------------------------------------------------

    @app.get("/admin/audit")
    def audit_log(request: Request) -> JSONResponse:
        return JSONResponse({"records": records.audit_log(ctx(request), dict(request.query_params))})

    @app.get("/admin/audit/verify")
    def audit_verify(request: Request) -> JSONResponse:
        return JSONResponse(records.audit_verify(ctx(request)))

    # --- attachments -------------------------------------------------------------------------

    @app.post("/attachments")
    async def upload(request: Request) -> JSONResponse:
        c = ctx(request)
        patient = request.query_params.get("patient", "").removeprefix("Patient/")
        if not fhir.ID_RE.match(patient):
            raise fhir.FhirError("add ?patient=Patient/<id>")
        limit = settings.max_attachment_bytes
        data = bytearray()
        async for chunk in request.stream():
            data.extend(chunk)
            if len(data) > limit:
                raise Conflict(f"attachments are limited to {limit // (1024 * 1024)} MB", 413)
        result = records.attach(c, patient, request.headers.get("content-type", ""), bytes(data), limit)
        return JSONResponse(result, status_code=201)

    @app.get("/attachments/{aid}")
    def download(aid: str, request: Request) -> Response:
        content_type, data = records.download(ctx(request), aid)
        return Response(
            data,
            media_type=content_type,
            headers={
                "Content-Disposition": f'attachment; filename="{aid}"',
                "Content-Security-Policy": "sandbox; default-src 'none'",
            },
        )

    # --- FHIR REST -----------------------------------------------------------------------------

    @app.get("/fhir/Patient/{pid}/$everything")
    def everything(pid: str, request: Request) -> FhirResponse:
        return FhirResponse(records.everything(ctx(request), pid))

    @app.post("/fhir/{r_type}")
    async def create(r_type: str, request: Request) -> FhirResponse:
        c = ctx(request)
        created = records.create(c, r_type, await json_body(request))
        r = with_meta(created, 201)
        r.headers["Location"] = (
            f"{records.base_url}/fhir/{r_type}/{created['id']}/_history/{created['meta']['versionId']}"
        )
        return r

    @app.get("/fhir/{r_type}")
    def search(r_type: str, request: Request) -> FhirResponse:
        if r_type not in fhir.SUBJECT_PATH and r_type != "Patient":
            raise fhir.FhirError(f"resource type {r_type} is not supported", 404, "not-supported")
        return FhirResponse(records.search(ctx(request), r_type, dict(request.query_params)))

    @app.get("/fhir/{r_type}/{rid}")
    def read(r_type: str, rid: str, request: Request) -> FhirResponse:
        return with_meta(records.read(ctx(request), r_type, rid))

    @app.put("/fhir/{r_type}/{rid}")
    async def update(r_type: str, rid: str, request: Request) -> FhirResponse:
        c = ctx(request)
        return with_meta(records.update(c, r_type, rid, await json_body(request), request.headers.get("if-match")))

    @app.delete("/fhir/{r_type}/{rid}", status_code=204)
    def delete(r_type: str, rid: str, request: Request) -> Response:
        records.delete(ctx(request), r_type, rid)
        return Response(status_code=204)

    @app.get("/fhir/{r_type}/{rid}/_history")
    def history(r_type: str, rid: str, request: Request) -> FhirResponse:
        return FhirResponse(records.history(ctx(request), r_type, rid))

    return app


def app_factory() -> FastAPI:
    """Entry point for uvicorn: ``uvicorn afya.app:app_factory --factory``."""
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    return create_app()
