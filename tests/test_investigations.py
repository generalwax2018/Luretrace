import json
from datetime import datetime, timezone

import pytest

pytest.importorskip("fastapi")
from fastapi.testclient import TestClient

from luretrace import actions, pipeline
from luretrace.config import Config
from luretrace.models import Hop, Verdict
from webapp import gate, server
from webapp import investigations as inv
from webapp.gate_core import VerdictCache


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("LURETRACE_SCANS", str(tmp_path))
    monkeypatch.delenv("LURETRACE_CASE_DB", raising=False)
    return TestClient(server.app)


def seed(root, name, url="https://example.org/a", host="bad.example", **kw):
    d = root / name
    d.mkdir()
    v = Verdict(
        url,
        url,
        "malicious",
        90,
        True,
        started_at=datetime.now(timezone.utc).isoformat(),
        hops=[Hop(0, url, final_url="https://" + host + "/")],
    ).to_dict()
    v.update(kw)
    (d / "report.json").write_text(json.dumps(v))


def test_review_history_and_labels(client, tmp_path):
    seed(tmp_path, "first", source="gateway", gateway_verdict="clean")
    route = "/scans/first/review"
    data = dict(finding="phish", analyst="Alex", note="<b>evidence</b>")
    assert client.post(route, data=data).status_code == 403
    data["csrf"] = server.csrf_token()
    assert client.post(route, data=data, headers={"origin": "https://other.test"}).status_code == 403
    assert "&lt;b&gt;" in client.post(route, data=data).text
    assert "1 confirmed phishing" in client.get("/effectiveness").text
    assert "https://example.org/a,phish" in client.get("/labels.csv").text
    for value in ["pending", "simulation", "false_positive"]:
        data["finding"] = value
        assert client.post(route, data=data).status_code == 200
        labels = client.get("/labels.csv").text
        assert ("benign" in labels) == (value == "false_positive")
        assert ",phish" not in labels
    assert len(inv.reviews()["first"]) == 4
    assert inv.index()[0]["label"] == "malicious"
    assert "Alex" in client.get("/scans/first/incident.txt").text


def test_linkage(client, tmp_path):
    seed(tmp_path, "a", recipients=["a@org.test"])
    seed(tmp_path, "b", "https://example.org/b", message_id="m")
    seed(tmp_path, "c", "https://example.org/c", "other.test", message_id="m")
    for i in ("d", "e"):
        seed(tmp_path, i, "https://sharepoint.com/" + i, "sharepoint.com")
    groups = inv.campaigns(inv.index())
    assert len(groups) == 1 and groups[0]["urls"] == 3
    assert "a@org.test" in client.get("/campaigns").text
    assert "Related group" in client.get("/scans/a/incident.txt").text


def test_changes(client, tmp_path):
    seed(tmp_path, "a", label="clean", started_at="2020-01-01", host="old.test")
    seed(tmp_path, "b", signals=[{"name": "new_signal", "score": 90, "detail": "fixture"}])
    for url in ["/scans/b", "/scans/b/incident.txt"]:
        body = client.get(url).text
        assert "Verdict changed from clean to malicious" in body
        assert "+ new_signal" in body and "Destination changed" in body


def test_shadow_gate(client, tmp_path, monkeypatch):
    seed(tmp_path, "shadow", shadow_mode=True)
    assert not actions.verdicts_from_reports(tmp_path)
    assert not VerdictCache().get("https://example.org/a")
    monkeypatch.setenv("LURETRACE_SHADOW_MODE", "1")
    monkeypatch.setattr(gate, "_shadow_cache", VerdictCache(include_shadow=True))
    g = TestClient(gate.gate_app)
    r = g.post("/check", json={"url": "https://example.org/a"}).json()
    assert r["action"] == "allow" and r["would_action"] == "block"
    assert g.post("/check", json={"url": "file:///tmp"}).json()["action"] == "block"
    assert "block · 1" in client.get("/effectiveness").text


async def test_shadow_worker(tmp_path, monkeypatch):
    async def fake(url, cfg, outdir):
        return [Hop(0, url, final_url=url)], True

    monkeypatch.setattr(pipeline, "detonate", fake)
    cfg = Config(
        output_dir=str(tmp_path),
        shadow_mode=True,
        allow_private_networks=True,
        blocklist_path=str(tmp_path / "block"),
        ioc_dir=str(tmp_path / "ioc"),
        graph={"mailbox": "test"},
        purge_on_malicious=True,
        malicious_threshold=0,
        honeytoken={"enabled": True},
        webhook_url="https://example.invalid",
    )
    v = await pipeline.scan_url("https://example.org", cfg, "m", source="lake", gateway_verdict="passed")
    assert not await pipeline.notify(v, cfg)
    assert cfg.active_queue != cfg.rescan_queue
    assert len(v.actions) == 4 and all(a["planned"] for a in v.actions)
    assert len(list(tmp_path.iterdir())) == 1
    report = json.loads(next(tmp_path.glob("*/report.json")).read_text())
    assert report["gateway_verdict"] == "passed" and report["shadow_mode"]
