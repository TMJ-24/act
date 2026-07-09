# ACT Audit Trail (Phase 2 of 4)

Second component of the **Agent Control Tower** enforcement roadmap: a
local, append-only, hash-chained audit log for the decisions
[`act_policy_engine`](../policy-engine) makes.

Roadmap: policy engine → **audit trail (this)** → credential broker →
proxy/gateway mode. Phase 1 answers "did we block the dangerous call?";
this phase answers "can a customer's auditor trust the record of that,
after the fact, without trusting the agent process that wrote it?"

## How it works

Every record appended to an `AuditLog` is stored as:

```
record_hash = SHA256(previous_hash + canonical_json({sequence, record, previous_hash, chained_at}))
```

Each record's hash depends on the previous record's hash, so editing or
deleting any earlier entry in the log file changes every hash computed after
it. `AuditLog.verify()` walks the whole chain, recomputes every hash, and
reports the first place it no longer matches -- see `tests/test_chain.py`
for tamper- and deletion-detection cases.

Storage is a local append-only JSONL file -- no database, no network --
matching `act_policy_engine`'s "no SaaS dependency" design: there's nothing
remote that needs to be reachable for the log to work.

## What this does *not* protect against

A hash chain alone only detects tampering with the *log file itself*. It
does not stop someone with write access to that file from deleting it and
starting a fresh, internally-consistent chain from record 0. Closing that
gap needs periodic **anchoring** -- committing the chain head hash to
storage independent of the log file, e.g. an S3 bucket with Object Lock
(WORM) enabled, so a customer's auditor can compare "what the live log
claims its history is" against "what was anchored externally at time T" and
notice a mismatch.

`AuditLog` calls an injected `AnchorBackend` every `anchor_every_n_records`
appends (see `act_audit_trail/anchor.py`). Only `NullAnchorBackend` is
implemented here -- it's a documented no-op, not a real anchor. A real
`S3ObjectLockAnchorBackend` needs infra decisions this package can't make on
its own (bucket, region, credentials, retention mode/period); see the
docstring in `anchor.py` for the shape it should have.

## Using it

```python
from act_audit_trail import AuditLog

log = AuditLog("audit.jsonl")               # or wherever the SDK keeps state
log.append(decision.to_audit_record())        # decision: act_policy_engine.PolicyDecision
...
result = log.verify()
assert result.ok, result.reason
```

## Running it

```bash
cd audit-trail
pip install -e . --break-system-packages   # this package has no dependencies of its own
python examples/demo.py                     # appends records, tampers with one, shows verify() catch it
python -m pytest tests/ -v                   # append/verify/tamper/persistence/anchoring cases
```

## Next in the roadmap

**Phase 3: credential broker.** Short-lived, scoped credentials issued per
tool call instead of a static API key baked into the agent, so a leaked
agent process can't be replayed outside the window (and scope) a
`PolicyDecision` actually authorized.
