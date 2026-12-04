"""The machine API, job records, context passthrough, and the gate's scan action."""
import json
import time
from pathlib import Path

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient  # noqa: E402

from luretrace import inbox, jobs  # noqa: E402
from luretrace.config import Config  # noqa: E402

TOKEN = "t0ken-for-tests"
AUTH = {"Authorization": f"Bearer {TOKEN}"}


@pytest.fixture
def env(tmp_path, monkeypatch):
    scans, box = tmp_path / "scans", tmp_path / "inbox"
    monkeypatch.setenv("LURETRACE_SCANS", str(scans))
    monkeypatch.setenv("LURETRACE_API_TOKEN", TOKEN)
    monkeypatch.setenv("LURETRACE_ALLOWLIST", "allowed.example")
    monkeypatch.delenv("LURETRACE_INBOX", raising=False)
    monkeypatch.delenv("LURETRACE_SUBMIT_MODE", raising=False)
    return scans, box


def _client():
    from webapp.server import app
    return TestClient(app)


def test_api_disabled_without_token(env, monkeypatch):
    monkeypatch.delenv("LURETRACE_API_TOKEN")
    with _client() as c:
        assert c.post("/api/v1/scans", json={"url": "https://x.example/"}).status_code == 503
        assert c.get("/api/v1/scans/20261204T101010000000-abcd1234").status_code == 503


def test_token_required_and_checked(env):
    with _client() as c:
        assert c.post("/api/v1/scans", json={"url": "https://x.example/"}).status_code == 401
        bad = {"Authorization": "Bearer nope"}
        assert c.post("/api/v1/scans", json={"url": "https://x.example/"}, headers=bad).status_code == 401
        assert c.get("/api/v1/scans/20261204T101010000000-abcd1234", headers=bad).status_code == 401


@pytest.mark.parametrize("body", [
    {}, {"url": ""}, {"url": "ftp://x.example/"}, {"url": "javascript:alert(1)"},
    {"url": "https://x.example/" + "a" * 3000},
    {"url": "https://x.example/", "recipients": "a@b.example"},
    {"url": "https://x.example/", "recipients": ["a@b.example"] * 21},
    {"url": "https://x.example/", "context": []},
    {"url": "https://x.example/", "context": {"k": "v" * 5000}},
])
def test_rejects_bad_requests(env, body):
    with _client() as c:
        assert c.post("/api/v1/scans", json=body, headers=AUTH).status_code == 400


def test_rejects_non_json(env):
    with _client() as c:
        r = c.post("/api/v1/scans", content=b"not json", headers=AUTH)
        assert r.status_code == 400


def test_unknown_or_malformed_job_is_404(env):
    with _client() as c:
        assert c.get("/api/v1/scans/20261204T101010000000-abcd1234", headers=AUTH).status_code == 404
        assert c.get("/api/v1/scans/..%2F..%2Fetc", headers=AUTH).status_code == 404
        assert c.get("/api/v1/scans/not-a-job", headers=AUTH).status_code == 404


def test_queue_mode_lifecycle(env, monkeypatch):
    scans, box = env
    monkeypatch.setenv("LURETRACE_INBOX", str(box))
    with _client() as c:
        r = c.post("/api/v1/scans", headers=AUTH, json={
            "url": "https://lure.example/doc", "recipients": ["ceo@corp.example"],
            "context": {"correlation_id": "abc-123"}})
        assert r.status_code == 202
        job_id = r.json()["job_id"]
        assert r.json()["mode"] == "queue" and jobs.valid_job_id(job_id)

        queued = json.loads((box / f"{job_id}.url.json").read_text())
        assert queued["url"] == "https://lure.example/doc" and queued["job_id"] == job_id
        assert queued["context"]["correlation_id"] == "abc-123"
        assert queued["context"]["recipients"] == ["ceo@corp.example"]
        assert c.get(f"/api/v1/scans/{job_id}", headers=AUTH).json()["status"] == "queued"

        jobs_claimed = list(inbox.claim(box))
        assert [j.job_id for j in jobs_claimed] == [job_id]
        assert c.get(f"/api/v1/scans/{job_id}", headers=AUTH).json()["status"] == "running"

        inbox.fail(jobs_claimed[0])
        body = c.get(f"/api/v1/scans/{job_id}", headers=AUTH).json()
        assert body["status"] == "failed" and body["result"] is None


def test_local_mode_returns_a_result_even_for_skipped_links(env):
    with _client() as c:
        r = c.post("/api/v1/scans", headers=AUTH, json={
            "url": "https://allowed.example/page", "context": {"correlation_id": "xyz"}})
        assert r.status_code == 202 and r.json()["mode"] == "local"
        job_id = r.json()["job_id"]
        for _ in range(100):
            body = c.get(f"/api/v1/scans/{job_id}", headers=AUTH).json()
            if body["status"] in ("done", "failed"):
                break
            time.sleep(0.1)
        assert body["status"] == "done"
        assert body["context"]["correlation_id"] == "xyz"
        assert body["result"]["label"] == "skipped"
        # nothing that names a path on the scanner host
        assert "artifacts_dir" not in json.dumps(body) and "/tmp" not in json.dumps(body["result"])


def test_job_records_are_not_scans(env):
    scans, _ = env
    from webapp import store
    jobs.record_failed(scans, "20261204T101010000000-abcd1234", "boom")
    assert (scans / "_jobs" / "20261204T101010000000-abcd1234.json").is_file()
    assert store.load_index() == []


def test_public_view_strips_paths_and_page_text():
    verdict = {
        "label": "malicious", "score": 85, "complete": True, "url": "https://a.example/",
        "original_url": "https://a.example/", "artifacts_dir": "/srv/scans/20261204T1-ab",
        "signals": [{"name": "brand_login_off_domain", "score": 80, "detail": "d", "hop": 1}],
        "actions": [{"action": "ioc_export", "path": "/srv/iocs/x.json"}],
        "hops": [{"index": 0, "requested_url": "https://a.example/", "final_url": "https://b.example/",
                  "text_excerpt": "secret page text", "screenshot": "/srv/scans/x/hop_0.png",
                  "html_path": "/srv/scans/x/hop_0.html", "has_password_field": True,
                  "downloads": [{"filename": "f.html", "sha256": "a" * 64, "path": "/srv/x.bin"}]}],
    }
    out = jobs.public_view(verdict)
    flat = json.dumps(out)
    assert "/srv" not in flat and "secret page text" not in flat
    assert out["scan_id"] == "20261204T1-ab" and out["final_url"] == "https://b.example/"
    assert out["actions"] == ["ioc_export"]
    assert out["hops"][0]["downloads"] == [{"sha256": "a" * 64, "filename": "f.html"}]


def test_drain_carries_job_id_and_context_through_the_worker(tmp_path):
    from luretrace import cli
    box = tmp_path / "inbox"
    cfg = Config(output_dir=str(tmp_path / "scans"), inbox_dir=str(box),
                 allowlist_domains=["allowed.example"], rescan_auto=False)
    path = inbox.enqueue_url(box, "https://allowed.example/x", source="api",
                             context={"correlation_id": "c-1", "recipients": ["a@corp.example"]})
    job_id = inbox.job_id_of(path)
    verdicts = cli._drain(cfg, False)
    assert [v.job_id for v in verdicts] == [job_id]
    assert verdicts[0].context["correlation_id"] == "c-1"
    record = jobs.read_job(cfg.output_dir, job_id)
    assert record["status"] == "done" and record["context"]["correlation_id"] == "c-1"
    assert not list(box.glob("*.claimed"))


def test_drain_records_failure_for_a_job_that_crashes(tmp_path, monkeypatch):
    from luretrace import cli
    box = tmp_path / "inbox"
    cfg = Config(output_dir=str(tmp_path / "scans"), inbox_dir=str(box), rescan_auto=False)
    path = inbox.enqueue_url(box, "https://lure.example/x", context={"k": "v"})
    job_id = inbox.job_id_of(path)

    async def boom(*a, **k):
        raise RuntimeError("no browser here")
    monkeypatch.setattr(cli, "scan_url", boom)
    assert cli._drain(cfg, False) == []
    record = jobs.read_job(cfg.output_dir, job_id)
    assert record["status"] == "failed" and "no browser" in record["error"]
    assert record["context"] == {"k": "v"}
    assert (box / "failed" / f"{job_id}.url.json").exists()


def test_old_inbox_files_without_job_id_still_drain(tmp_path):
    from luretrace import cli
    box = tmp_path / "inbox"
    box.mkdir()
    (box / "20261001T000000000000-deadbeef.url.json").write_text(
        json.dumps({"url": "https://allowed.example/x", "source": "console"}))
    cfg = Config(output_dir=str(tmp_path / "scans"), inbox_dir=str(box),
                 allowlist_domains=["allowed.example"], rescan_auto=False)
    got = cli._drain(cfg, False)
    assert len(got) == 1 and got[0].job_id == "20261001T000000000000-deadbeef"


# --- gate: unknown_action=scan -------------------------------------------------------------

@pytest.fixture
def gate(tmp_path, monkeypatch):
    from webapp import gate_core
    monkeypatch.setattr(gate_core, "_queued", {})
    monkeypatch.setattr(gate_core, "_queue_times", [])
    monkeypatch.setenv("LURETRACE_SCANS", str(tmp_path / "scans"))
    cache = gate_core.VerdictCache()
    return gate_core, cache, tmp_path / "inbox"


def test_gate_scan_queues_once_and_isolates(gate):
    core, cache, box = gate
    policy = core.Policy(unknown_action="scan", scan_inbox=str(box))
    d = core.decide("https://new.example/a", policy, cache=cache)
    assert d.action == "isolate" and d.reason == "queued_for_scan"
    assert len(list(box.glob("*.url.json"))) == 1
    queued = json.loads(next(box.glob("*.url.json")).read_text())
    assert queued["url"] == "https://new.example/a" and queued["source"] == "gate"
    again = core.decide("https://new.example/a", policy, cache=cache)
    assert again.action == "isolate" and len(list(box.glob("*.url.json"))) == 1


def test_gate_scan_without_inbox_isolates(gate):
    core, cache, _ = gate
    d = core.decide("https://new.example/a", core.Policy(unknown_action="scan"), cache=cache)
    assert (d.action, d.reason) == ("isolate", "scan_unavailable")


def test_gate_scan_is_rate_limited(gate):
    core, cache, box = gate
    policy = core.Policy(unknown_action="scan", scan_inbox=str(box), scan_per_minute=3)
    for i in range(6):
        d = core.decide(f"https://new{i}.example/", policy, cache=cache)
        assert d.action == "isolate"
    assert len(list(box.glob("*.url.json"))) == 3
    assert d.reason == "scan_rate_limited"


def test_gate_scan_never_allows_and_still_blocks_known_bad(gate):
    core, cache, box = gate
    policy = core.Policy(unknown_action="scan", scan_inbox=str(box))
    scans = Path(__import__("os").environ["LURETRACE_SCANS"]) / "20261204T100000-aaaa1111"
    scans.mkdir(parents=True)
    (scans / "report.json").write_text(json.dumps({
        "url": "https://bad.example/", "original_url": "https://bad.example/", "label": "malicious",
        "score": 90, "complete": True, "started_at": "2026-12-04T10:00:00+00:00", "hops": [],
        "signals": []}))
    assert core.decide("https://bad.example/", policy, cache=cache).action == "block"
    assert not box.exists() or not list(box.glob("*.url.json"))
