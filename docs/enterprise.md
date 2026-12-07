# Adopting luretrace in an enterprise

luretrace is a back-end service, not an endpoint agent. Nothing is installed on laptops or in mail
clients. It reads mail your organisation already collects and sends results to tools you already run.

## Adoption steps, least change first

| Step | What changes | What you need |
| --- | --- | --- |
| 1. Analyst-driven | Analysts submit a link or `.eml` in the console, or another tool calls the [API](api.md) | One container; no mail-flow change |
| 2. Reported-phish mailbox | Point the "Report phish" button at a mailbox that `luretrace watch` reads (IMAP or Graph) | A mailbox, read access |
| 3. BCC rule | One transport rule copies inbound external mail with links to a dedicated mailbox | One mail-flow rule; retention policy for that mailbox |
| 4. Ingest | `luretrace ingest` pulls links from Mimecast or a data lake / SIEM | Connector credentials |
| 5. Click-time gate | Your web gateway or isolation product asks `/check` and acts on allow / block / isolate | A policy change on the enforcement side |

Results leave through existing channels: a signed webhook (ServiceNow, Sentinel, SOAR, Slack), IOC
and blocklist files for gateways and DNS filters, and exit codes for scripts.

## Where installs are tightly restricted

- **One workload.** A container (or one VM with Python and Chromium) in an isolated network segment
  or cloud subscription. No endpoint software, no browser extension, no kernel component.
- **Outbound only.** It opens no inbound connections to the corporate network. `docker-compose.egress.yml`
  puts the worker behind a proxy that refuses private destinations.
- **Least privilege.** The mailbox account needs read access only, and Graph access can be limited to
  the one mailbox. Mail purge (`purge_on_malicious`) and the honeytoken are off by default; a pilot needs neither.
- **Split roles.** Run the console and API on one host and the detonation worker on another. The API
  only queues work (`LURETRACE_INBOX`); the isolated worker does the visiting.

## Questions security and legal will ask

- **Egress identity.** Detonation visits hostile sites, and the attacker can see the visit. Use egress that does
  not tie back to your organisation, as for any malware-analysis host.
- **Side effects.** Opening a link is an action. One-time links, unsubscribe links and phishing-simulation
  trackers will fire. Put those domains in `allowlist_domains`.
- **Data.** A BCC mailbox holds copies of real mail. Set retention and access controls for it, and for the
  scan folder (screenshots and captured pages are live hostile content).
- **Assurance.** This is a beta. It has not been run against real phishing, and the Graph, Mimecast,
  data-lake and gate paths have not been run against a live tenant. Pilot it in parallel with your
  existing gateway, compare verdicts, and tune `allowlist_domains` and `trusted_login_domains` before
  anything acts on its output automatically.
- **Backstop.** It makes you faster; it does not replace phishing-resistant MFA and device-compliance
  policies. See [identity-hardening.md](identity-hardening.md).
