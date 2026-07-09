# ACT Policy Engine (Phase 1 of 4)

This is the enforcement roadmap's first component for **Agent Control
Tower**: a local, embeddable, fail-closed policy engine that decides whether
an agent's tool call is allowed, using [Cedar](https://www.cedarpolicy.com/)
policy-as-code instead of hand-rolled Python `if` statements.

Roadmap: **policy engine (this)** → audit trail → credential broker →
proxy/gateway mode. Each phase changes what ACT can credibly claim to a
security buyer; this one alone moves it from "we log what agents did" to
"we can prevent what agents do."

## Why Cedar

- **Deny-by-default.** If no policy explicitly permits an action, it's
  denied. There's no way to forget to block a new dangerous tool -- it's
  blocked automatically until someone writes a permit for it.
- **Fast.** Policies and entities are parsed once into reusable handles;
  evaluation in this repo benchmarks at ~0.3ms mean / ~0.5ms p99 (see
  `benchmark.py`), far under the ~10ms budget needed to sit in the hot path
  of every tool call.
- **No SaaS dependency.** Everything runs in-process. "The policy engine is
  unreachable" isn't a failure mode that needs a fallback decision, because
  there's nothing remote to reach.
- **Auditable by construction.** Every decision comes back with the exact
  named policies that fired (`@id` annotations → `matched_policies`), so the
  audit trail (phase 2) has real reasoning to log, not just allow/deny.

## What's modeled

| Concept | Cedar role | Example |
|---|---|---|
| Agent | principal | `demo-support-agent`, with a team, environment, daily spend cap, and an allowlist of high-risk tools it may call |
| Tool | resource | `get_order_status` (low risk), `refund_payment` (high risk), `delete_database` (critical -- no permit exists, ever) |
| Tool call | action | `InvokeTool` |
| Everything that changes per-call | context | running spend, consecutive-same-tool-call count, human-approval flags |

Four policy files, each independently readable and testable:

- `01_risk_tiers.cedar` -- low/medium risk tools open by default; high-risk
  tools require the agent to be explicitly allowlisted *for that specific
  tool* (via a Cedar entity-set comparison, not string matching); critical
  tools have no permit statement anywhere, so they're always blocked.
- `02_spend_caps.cedar` -- forbids any call once an agent's daily spend
  exceeds its cap, overriding any permit.
- `03_loop_detection.cedar` -- forbids more than 5 consecutive calls to the
  same tool, regardless of that tool's risk tier.
- `04_human_approval.cedar` -- forbids calls flagged as needing a human
  sign-off until that sign-off is recorded.

## Running it

```bash
cd policy-engine
pip install -e . --break-system-packages   # installs cedarpy + this package
python examples/demo.py                    # 9 scenarios, one per policy branch
python -m pytest tests/ -v                  # 11 tests, including fail-closed cases
python benchmark.py                         # latency check against the 10ms budget
```

## Fail-closed, concretely

`PolicyEngine.evaluate()` never raises. Every error path -- an unregistered
agent, an unregistered tool, a bad policy reload, a bug in this file --
is caught and turned into a `PolicyDecision(allow=False, fail_closed=True,
error=...)`. Callers (the SDK interceptor) should treat `fail_closed=True`
as worth alerting on even though the tool call itself was correctly blocked:
it usually means the control plane's registry sync is behind, not that an
attack is happening.

`reload()` follows the same principle for policy changes: if the new policy
files fail to parse or fail schema validation, the engine logs the error and
keeps serving the previous good policy set rather than going policy-less.

## Extending this

- New tool → `engine.register_tool(ToolDef(id=..., risk_tier=...))`. If it's
  `CRITICAL`, it's blocked the moment it's registered -- no extra step needed.
- New risk category or a per-team spend cap → add a `.cedar` file; Cedar
  policies compose via forbid-wins-over-permit, so most extensions are pure
  additions, not edits to existing files.
- Wiring into the SDK that already exists (Python SDK, FastAPI backend,
  Next.js dashboard from the MVP) → see `INTEGRATION.md`.

## Next in the roadmap

**Phase 2: audit trail.** Every `PolicyDecision` already carries a
`decision_id`, ISO timestamp, and the exact policies that fired --
`to_audit_record()` shapes it to merge straight into the SDK's existing
trace events. The next step is hash-chaining those records
(`SHA256(previous_hash + record)`) with periodic anchor hashes written to
S3 Object Lock, so a customer's auditor can be shown the log wasn't
tampered with after the fact.
