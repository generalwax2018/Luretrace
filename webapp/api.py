"""Machine API: queue a scan, then poll for its result.

    POST /api/v1/scans        {"url": "...", "recipients": ["a@b"], "context": {...}}  -> 202 {job_id}
    GET  /api/v1/scans/{id}   -> {status: queued|running|done|failed, result?, context}

Detonation takes seconds to minutes, so the API is asynchronous. It is bearer-token only and is
switched off unless LURETRACE_API_TOKEN is set. It reuses the console's submit mode: with
LURETRACE_INBOX set the job is queued for the isolated worker (`luretrace watch` / `drain`),
otherwise it runs in this process.

Env:  LURETRACE_API_TOKEN        shared secret; the API answers 503 until it is set
      LURETRACE_API_CONCURRENCY  scans run at once in local mode (default 2)
      LURETRACE_API_MAX_PENDING  jobs accepted but unfinished in local mode (default 50)
"""
from __future__ import annotations

import asyncio
import hmac
import json
import os
from urllib.parse import urlsplit

from fastapi import APIRouter, Header, HTTPException, Request
from fastapi.responses import JSONResponse

from luretrace import inbox, jobs

router = APIRouter(prefix="/api/v1")

MAX_URL = 2048
MAX_RECIPIENTS = 20
MAX_CONTEXT_BYTES = 4096

_local_tasks: dict[str, asyncio.Task] = {}
_gate: asyncio.Semaphore | None = None


def _token() -> str:
    return os.environ.get("LURETRACE_API_TOKEN", "").strip()


def require_token(authorization: str | None = Header(default=None)) -> None:
    expected = _token()
    if not expected:
        raise HTTPException(status_code=503, detail="API disabled: LURETRACE_API_TOKEN is not set")
    given = ""
    if authorization and authorization.lower().startswith("bearer "):
        given = authorization[7:].strip()
    if not hmac.compare_digest(given.encode(), expected.encode()):
        raise HTTPException(status_code=401, detail="invalid token",
                            headers={"WWW-Authenticate": "Bearer"})


def _mode() -> str:
    from .server import _submit_mode
    return _submit_mode()


def _output_dir() -> str:
    from . import store
    return str(store.scans_dir())


def _clean_request(body: object) -> tuple[str, list[str], dict]:
    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="body must be a JSON object")
    url = body.get("url")
    if not isinstance(url, str) or not url.strip():
        raise HTTPException(status_code=400, detail="url is required")
    url = url.strip()
    if len(url) > MAX_URL:
        raise HTTPException(status_code=400, detail="url too long")
    if urlsplit(url).scheme.lower() not in ("http", "https"):
        raise HTTPException(status_code=400, detail="only http(s) links can be scanned")
    recipients = body.get("recipients", [])
    if not isinstance(recipients, list) or len(recipients) > MAX_RECIPIENTS or not all(
            isinstance(r, str) and 0 < len(r) <= 320 for r in recipients):
        raise HTTPException(status_code=400, detail="recipients must be a list of up to 20 addresses")
    context = body.get("context", {})
    if not isinstance(context, dict):
        raise HTTPException(status_code=400, detail="context must be an object")
    if len(json.dumps(context)) > MAX_CONTEXT_BYTES:
        raise HTTPException(status_code=400, detail="context too large")
    # Recipients travel in the context so the isolated worker (which only sees the queued file)
    # can feed the recipient_in_url signal.
    return url, recipients, {**context, "recipients": recipients} if recipients else context


async def _run_local(job_id: str, url: str, recipients: list[str], context: dict) -> None:
    from luretrace.pipeline import scan_url

    from .server import _build_cfg
    global _gate
    if _gate is None:
        _gate = asyncio.Semaphore(max(1, int(os.environ.get("LURETRACE_API_CONCURRENCY", "2"))))
    cfg = _build_cfg()
    try:
        async with _gate:
            await scan_url(url, cfg, recipients=recipients, job_id=job_id, context=context)
    except Exception as exc:  # e.g. no browser installed on this host
        jobs.record_failed(cfg.output_dir, job_id, (str(exc).splitlines() or [type(exc).__name__])[0],
                           context)
    finally:
        _local_tasks.pop(job_id, None)


@router.post("/scans", status_code=202)
async def create_scan(request: Request, authorization: str | None = Header(default=None)):
    require_token(authorization)
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=400, detail="body must be JSON") from None
    url, recipients, context = _clean_request(body)
    mode = _mode()
    if mode == "off":
        raise HTTPException(status_code=403, detail="scan submission is disabled on this host")
    job_id = jobs.new_job_id()
    if mode == "queue":
        inbox.enqueue_url(os.environ["LURETRACE_INBOX"], url, source="api", context=context,
                          job_id=job_id)
    else:
        limit = max(1, int(os.environ.get("LURETRACE_API_MAX_PENDING", "50")))
        if len(_local_tasks) >= limit:
            raise HTTPException(status_code=429, detail="too many scans pending",
                                headers={"Retry-After": "30"})
        _local_tasks[job_id] = asyncio.create_task(_run_local(job_id, url, recipients, context))
    return {"job_id": job_id, "status": "queued", "mode": mode}


@router.get("/scans/{job_id}")
def get_scan(job_id: str, authorization: str | None = Header(default=None)):
    require_token(authorization)
    if not jobs.valid_job_id(job_id):
        raise HTTPException(status_code=404, detail="unknown job")
    record = jobs.read_job(_output_dir(), job_id)
    if record is not None:
        return record
    if job_id in _local_tasks:
        return {"job_id": job_id, "status": "running", "result": None}
    inbox_dir = os.environ.get("LURETRACE_INBOX")
    state = inbox.job_state(inbox_dir, job_id) if inbox_dir else None
    if state == "failed":
        return {"job_id": job_id, "status": "failed", "result": None,
                "error": "the worker could not run this job"}
    if state:
        return {"job_id": job_id, "status": state, "result": None}
    return JSONResponse({"detail": "unknown job"}, status_code=404)
