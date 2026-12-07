# Scan API

A small asynchronous HTTP API for other tools (a mail-analysis app, a SOAR playbook) to queue a
scan and read its result. Detonation takes seconds to minutes, so a request returns a job id and
the caller polls.

It is bearer-token only and **off until `LURETRACE_API_TOKEN` is set**.

```bash
export LURETRACE_API_TOKEN="$(openssl rand -hex 32)"
export LURETRACE_SCANS=./scans
export LURETRACE_INBOX=./inbox        # recommended: the isolated worker drains this
uvicorn webapp.server:app --port 8099
luretrace -c config.yaml watch        # worker; config: output_dir == LURETRACE_SCANS, inbox_dir == LURETRACE_INBOX
```

With `LURETRACE_INBOX` set the API only queues work and the isolated worker detonates it, so the
console host never opens hostile pages. Without it the API detonates in-process (`local` mode) -
fine for a lab, not for production. `LURETRACE_SUBMIT_MODE=off` disables submission entirely.

## `POST /api/v1/scans`

```json
{"url": "https://example.org/doc", "recipients": ["ceo@corp.example"], "context": {"correlation_id": "abc"}}
```

- `url` (required): http(s), at most 2048 characters.
- `recipients` (optional, up to 20): feeds the `recipient_in_url` signal.
- `context` (optional, at most 4 KB): echoed back unchanged on the result.

Returns `202 {"job_id": "...", "status": "queued", "mode": "queue|local"}`. Errors: `400` bad
request, `401` bad token, `403` submission off, `429` too many pending (local mode), `503` API
disabled.

## `GET /api/v1/scans/{job_id}`

`status` is `queued`, `running`, `done` or `failed`. When `done`, `result` holds:

`label` (`clean | suspicious | malicious | skipped`), `score`, `complete`, `url`, `final_url`,
`signals[]`, `hops[]` (URL, title, redirects, credential-form flags, downloads with SHA-256),
`actions[]` (names only) and `scan_id` (the folder shown in the console). It never contains
filesystem paths or captured page text; screenshots and HAR files stay in the console.

**Read the label carefully.** `skipped` means the link was not detonated (allow-listed or a
non-public address) - it is not a clean verdict. `suspicious` with `complete: false` means the
chain could not be followed to its end (CAPTCHA, error, hop limit, unresolved domain); treat it as
unverified, not safe.

## Gate: `LURETRACE_UNKNOWN_ACTION=scan`

For a link with no verdict (or a stale clean one) the gate queues it in `LURETRACE_INBOX` (once per
10 minutes per link, at most `LURETRACE_GATE_SCAN_PER_MINUTE`, default 30) and **still isolates this
click**. The next click finds the verdict in the cache. Without an inbox the gate isolates and
reports `scan_unavailable`.
