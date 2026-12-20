"""Derived investigation views. Original evidence is never edited."""

import os
import re
import sqlite3
from collections import Counter, defaultdict
from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from pathlib import Path

from luretrace.actions import _shared_infrastructure
from luretrace.domains import host_of, in_domains

from . import store

CHOICES = {
    "phish": "Confirmed phishing",
    "false_positive": "False positive",
    "benign": "Legitimate",
    "simulation": "Authorized simulation",
    "pending": "Needs investigation",
}
LABELS = {"phish": "phish", "false_positive": "benign", "benign": "benign"}


def database():
    return Path(os.getenv("LURETRACE_CASE_DB") or store.scans_dir() / "investigations.sqlite3")


@contextmanager
def connect():
    path = database()
    path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(path, timeout=10)) as db, db:
        db.row_factory = sqlite3.Row
        db.execute("""CREATE TABLE IF NOT EXISTS reviews
            (scan TEXT, analyst TEXT, finding TEXT, note TEXT, verdict TEXT, stamp TEXT)""")
        db.execute("""CREATE TABLE IF NOT EXISTS checks
            (day TEXT, action TEXT, n INTEGER, PRIMARY KEY(day, action))""")
        yield db


def now():
    return datetime.now(timezone.utc)


def log_check(action):
    with connect() as db:
        db.execute(
            """INSERT INTO checks VALUES (?, ?, 1)
            ON CONFLICT(day,action) DO UPDATE SET n=n+1""",
            (now().date().isoformat(), action),
        )


def review(scan, analyst, finding, note, verdict):
    with connect() as db:
        db.execute(
            "INSERT INTO reviews VALUES (?,?,?,?,?,?)",
            (scan, analyst, finding, note, verdict, now().isoformat()),
        )


def reviews():
    history = defaultdict(list)
    if database().exists():
        with connect() as db:
            for r in db.execute("SELECT * FROM reviews ORDER BY rowid DESC"):
                history[r["scan"]].append(dict(r))
    return history


def index():
    history = reviews()
    rows = store.load_index()
    for r in rows:
        r["reviews"] = history[r["id"]]
        r["finding"] = r["reviews"][0]["finding"] if r["reviews"] else ""
    return rows


def effectiveness(rows, days):
    start = (now().date() - timedelta(days=days - 1)).isoformat()
    checks = {}
    if database().exists():
        with connect() as db:
            checks = dict(
                db.execute("SELECT action,sum(n) FROM checks WHERE day>=? GROUP BY action", (start,))
            )
    recent = [r for r in rows if r["started_at"] >= start]
    passed = [
        r
        for r in recent
        if str(r["gateway"]).strip().lower()
        in {"allow", "allowed", "pass", "passed", "clean", "benign", "safe"}
    ]
    flagged = [r for r in passed if r["label"] in store.FAIL_LABELS]
    shadow = [r for r in recent if r["shadow"]]
    simulated = Counter(a["action"] for r in shadow for a in r["actions"] if a.get("planned"))
    return dict(
        checks=checks,
        planned=simulated,
        shadow=len(shadow),
        passed=len(passed),
        flagged=flagged,
        confirmed=sum(r["finding"] == "phish" for r in flagged),
        incomplete=sum(not r["complete"] for r in flagged),
        benign=sum(LABELS.get(r["finding"]) == "benign" for r in flagged),
    )


def campaigns(rows):
    """Connected components over flagged scans, with the shared evidence shown."""
    shared = _shared_infrastructure()
    groups = defaultdict(list)
    parents = {}

    def root(i):
        while parents[i] != i:
            parents[i] = parents[parents[i]]
            i = parents[i]
        return i

    for r in rows:
        if r["label"] not in store.FAIL_LABELS and r["finding"] != "phish":
            continue
        i = r["id"]
        parents[i] = i
        keys = {"SHA-256 " + h.lower() for h in r["hashes"] if re.fullmatch("[a-fA-F0-9]{64}", h)}
        try:
            host = host_of(r["final_url"])
        except ValueError:
            host = ""
        if host and not in_domains(host, shared):
            keys.add("Destination " + host)
        if r["message_id"]:
            keys.add("Message " + r["message_id"])
        if r["url"]:
            keys.add("URL " + r["url"])
        for key in sorted(keys):
            members = groups[key]
            if members:
                parents[root(i)] = root(members[0])
            members.append(i)

    buckets = defaultdict(list)
    evidence = defaultdict(list)
    for r in rows:
        if r["id"] in parents:
            buckets[root(r["id"])].append(r)
    for key, members in groups.items():
        if len(members) > 1:
            evidence[root(members[0])].append(key)
    result = []
    for k, scans in buckets.items():
        if len(scans) < 2:
            continue
        code = sha256(min(s["id"] for s in scans).encode()).hexdigest()[:10]
        result.append(
            dict(
                code=code,
                scans=scans,
                evidence=evidence[k],
                urls=len({s["url"] for s in scans}),
                messages=len({s["message_id"] for s in scans if s["message_id"]}),
                recipients=sorted({u.lower() for s in scans for u in s["recipients"] if u}),
            )
        )
    return result


def timeline(rows, url):
    events = []
    previous = None
    for r in reversed(rows):
        if r["url"] != url:
            continue
        changes = []
        if previous:
            for field, name in (("label", "Verdict"), ("final_url", "Destination"), ("complete", "Complete")):
                if previous[field] != r[field]:
                    changes.append(f"{name} changed from {previous[field]} to {r[field]}")
            for sign, left, right in (("+", r, previous), ("−", previous, r)):
                changes.extend(sign + " " + s for s in sorted(set(left["names"]) - set(right["names"])))
        shot = f"hop_{r['shot']}.png"
        image = (
            shot
            if re.fullmatch(r"hop_\d+\.png", shot) and (store.scans_dir() / r["id"] / shot).is_file()
            else None
        )
        events.append(
            dict(scan=r, changes=changes or ["No change" if previous else "First observation"], image=image)
        )
        previous = r
    return events


def incident(scan_id, v, events, campaign):
    """Generate plain text from recorded evidence only."""
    lines = [
        f"LureTrace incident {scan_id}",
        f"Generated {now().isoformat()}",
        "Sensitive evidence. Treat URLs as unsafe.",
        "",
        f"The scanner rated this link {v['label']} with a score of {v['score']}.",
        "The scan completed." if v.get("complete") else "The scan was incomplete.",
        f"Original link: {v.get('original_url')}",
        f"Target: {v['url']}",
        f"Message: {v.get('message_id') or 'Unknown'}",
        f"Gateway: {v.get('source') or 'Unknown'} / {v.get('gateway_verdict') or 'Unknown'}",
    ]
    if campaign:
        lines.extend(
            [
                f"Related group {campaign['code']} ({len(campaign['scans'])} scans)",
                *campaign["evidence"],
                "Related scans: " + ", ".join(s["id"] for s in campaign["scans"]),
            ]
        )
    lines += ["", "Observed chain"]
    for h in v.get("hops", []):
        lines.append(f"{h['index']}  {h.get('final_url') or h.get('requested_url')}")
        lines.extend(f"  SHA-256 {d.get('sha256')}" for d in h.get("downloads", []))
    lines += ["", "Detection evidence"]
    lines.extend(f"{s['name']} ({s['score']}): {s['detail']}" for s in v.get("signals", []))
    lines += ["", "History for this target"]
    for event in events:
        r = event["scan"]
        lines.append(f"{r['started_at']}  {r['id']}  {r['label']} ({r['score']})")
        lines.extend(event["changes"])
        for a in r["actions"]:
            lines.append("Planned: " + a["action"] if a.get("planned") else f"Action record: {a}")
        for rev in reversed(r["reviews"]):
            lines.append(f"{rev['stamp']}  {rev['analyst']}  {CHOICES[rev['finding']]}  {rev['note']}")
    return "\n".join(lines) + "\n"
