"""Job records: how an API caller learns the outcome of a scan it queued.

A job is identified by an opaque id. Its result is one JSON file under
``<output_dir>/_jobs/<job_id>.json``, written once the scan ends (or fails). The directory name
starts with an underscore so the console and the click-time gate, which only read
``<scan>/report.json``, never mistake a job record for a scan.
"""
from __future__ import annotations

import json
import os
import re
import secrets
from datetime import datetime, timezone
from pathlib import Path

from .models import Verdict

JOB_ID = re.compile(r"^[0-9]{8}T[0-9]{6,12}-[0-9a-f]{8}$")


def new_job_id() -> str:
    return f"{datetime.now(timezone.utc):%Y%m%dT%H%M%S%f}-{secrets.token_hex(4)}"


def valid_job_id(job_id: str) -> bool:
    return bool(JOB_ID.match(job_id or ""))


def jobs_dir(output_dir: str | Path) -> Path:
    return Path(output_dir) / "_jobs"


def _write(output_dir: str | Path, job_id: str, record: dict) -> None:
    if not valid_job_id(job_id):
        return
    target = jobs_dir(output_dir) / f"{job_id}.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(target.name + ".tmp")
    tmp.write_text(json.dumps(record), encoding="utf-8")
    os.replace(tmp, target)


def public_view(verdict: dict) -> dict:
    """The part of a verdict an API caller gets: no filesystem paths, no page text."""
    hops = []
    for h in verdict.get("hops", []):
        hops.append({
            "index": h.get("index"),
            "requested_url": h.get("requested_url"),
            "final_url": h.get("final_url"),
            "status": h.get("status"),
            "title": h.get("title"),
            "redirects": h.get("redirects", []),
            "followed_link_text": h.get("followed_link_text"),
            "has_password_field": h.get("has_password_field", False),
            "has_email_field": h.get("has_email_field", False),
            "form_actions": h.get("form_actions", []),
            "captcha": h.get("captcha"),
            "downloads": [{"sha256": d.get("sha256"), "filename": d.get("filename")}
                          for d in h.get("downloads", []) if isinstance(d, dict)],
            "error": h.get("error"),
        })
    artifacts = verdict.get("artifacts_dir")
    return {
        "label": verdict.get("label"),
        "score": verdict.get("score"),
        "complete": verdict.get("complete"),
        "url": verdict.get("url"),
        "original_url": verdict.get("original_url"),
        "final_url": next((h["final_url"] for h in reversed(hops) if h.get("final_url")), None),
        "signals": [{"name": s.get("name"), "score": s.get("score"), "detail": s.get("detail"),
                     "hop": s.get("hop")} for s in verdict.get("signals", [])],
        "hops": hops,
        "actions": [a.get("action") for a in verdict.get("actions", []) if isinstance(a, dict)],
        "scan_id": Path(artifacts).name if artifacts else None,
        "started_at": verdict.get("started_at"),
    }


def record_done(output_dir: str | Path, verdict: Verdict) -> None:
    if not verdict.job_id:
        return
    _write(output_dir, verdict.job_id, {
        "job_id": verdict.job_id, "status": "done", "finished_at": datetime.now(timezone.utc).isoformat(),
        "context": verdict.context, "result": public_view(verdict.to_dict()),
    })


def record_failed(output_dir: str | Path, job_id: str, error: str, context: dict | None = None) -> None:
    _write(output_dir, job_id, {
        "job_id": job_id, "status": "failed", "finished_at": datetime.now(timezone.utc).isoformat(),
        "context": context or {}, "error": error[:300], "result": None,
    })


def read_job(output_dir: str | Path, job_id: str) -> dict | None:
    if not valid_job_id(job_id):
        return None
    path = jobs_dir(output_dir) / f"{job_id}.json"
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
