# ACT Control Plane

A minimal, unauthenticated, read-only FastAPI backend over an
[`act-audit-trail`](../audit-trail) log -- the "FastAPI backend" that
`policy-engine/INTEGRATION.md` and the phase READMEs assume exists
alongside the SDK and a dashboard. It didn't exist in this repo before this
package; this is scaffolding for whatever comes next, not a production
control plane.

## What it does

Point `create_app()` at an `AuditLog` (the same file a `ControlTower` or
`PolicyGateway` was configured to write to via `audit_log_path`) and it
turns the raw hash-chained JSONL into browsable, filterable JSON -- and a
small dashboard:

- `GET /` -- a single-page dashboard (`static/dashboard.html`, vanilla
  HTML/CSS/JS, no build step, no new dependency): stat tiles for
  total/allowed/denied and chain integrity, a bar chart of which named
  policies matched most often, and a filterable decisions table. Fetches
  the JSON endpoints below over same-origin `fetch()`, so no CORS wiring is
  needed as long as you keep it behind one process.
- `GET /health` -- liveness.
- `GET /decisions?agent_id=&tool_id=&allowed=&limit=` -- newest-first list,
  optionally filtered.
- `GET /decisions/{sequence}` -- a single record, `404` if it doesn't exist.
- `GET /verify` -- runs `AuditLog.verify()` and reports whether the chain is
  intact (and where it broke, if not).
- `GET /stats` -- total / allowed / denied counts and a tally of which
  named policies matched most often.

## What it deliberately does not do

**No authentication.** Anyone who can reach this process can read every
decision in the log. That's fine for local development against your own
audit log; it is not fine to expose as-is. Auth design -- API keys? a
reverse proxy with its own auth? full OAuth/SSO for a real multi-user
dashboard? -- is a decision only whoever operates this can make, so nothing
here guesses at one. Wire real auth in front of this (or into it) before
this ever listens on anything but `127.0.0.1`.

**No write endpoints.** This can't approve a run, register a tool, or
change policy -- it only reads. `ControlTower`/`PolicyGateway` remain the
only things that write to the audit log.

**Reads the whole file per request.** `AuditLog` has no index; every
endpoint here does a linear scan of the JSONL file. Fine at the scale one
agent's audit log reaches in a demo; a real control plane would need an
actual database, which is a bigger step than this package takes.

## Running it

```bash
cd control-plane
pip install -e ../audit-trail --break-system-packages
pip install -e . --break-system-packages
python examples/demo.py       # writes a few decisions, then serves them
python -m pytest tests/ -v
```
