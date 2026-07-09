# ACT Gateway (Phase 4 of 4)

Fourth and final component of the **Agent Control Tower** enforcement
roadmap: a local HTTP gateway standing between an agent and its tools.

Roadmap: policy engine → audit trail → credential broker → **proxy/gateway
mode (this)**. Phases 1-3 gave an agent process the pieces to check policy
and use scoped credentials *if it chose to*. This phase takes that choice
away: the agent's tool-calling code talks to this gateway over HTTP instead
of calling a tool's backend directly, so a compromised or just-buggy agent
can't skip `PolicyEngine.evaluate()` or `CredentialBroker.issue()` even if
it wanted to -- the code that would let it isn't in the agent process at
all.

## What's tracked authoritatively vs. self-reported

Two fields the gateway can observe directly are tracked in the gateway
itself, never trusted from the request body:

- **`consecutive_same_tool_calls`** -- computed from the actual sequence of
  `/invoke` calls seen for a `run_id`. There's no field in the request for
  a compromised agent to report a favorable (lower) number in the first
  place.
- **`human_approved`** -- set only by an explicit `POST /approve`, meant to
  come from the control-plane dashboard/API, not the agent.

Spend is the one exception, matching the trust boundary
`agent_control_tower.ControlTower` already has: actual dollar cost is only
known after a call executes (e.g. from an LLM provider's usage response),
so it's reported via `POST /cost` after the fact rather than computed by
the gateway.

## Endpoints

- `POST /invoke` -- `{agent_id, tool_id, run_id, tool_input, requires_human_approval?}`.
  Evaluates policy, appends to the audit log if configured, and on allow:
  issues a credential (if a broker is configured) and forwards to the
  tool's registered backend (if one is), returning its response. On deny:
  `403` with the policy engine's audit record (which policies matched).
- `POST /approve` -- `{run_id}`. Marks a run as human-approved.
- `POST /cost` -- `{agent_id, run_id, cost_usd}`. Adds to that run's and
  that agent's running spend.

## Defense in depth: the credential closes the "skip the gateway" gap

`/invoke` forwards the credential issued by `CredentialBroker.issue()` to
the backend as an `X-ACT-Credential` header, but does **not** redeem it
itself -- redeeming is the executor's job. A backend that requires a valid,
freshly-issued, single-use credential (by calling `broker.redeem()` itself,
sharing the same `CredentialBroker`) can reject any request that didn't
come through the gateway, even from an agent that has the backend's URL and
tries to call it directly. See `tests/test_gateway.py::
test_forwards_allowed_call_to_registered_backend_with_credential_header`
for this proven end-to-end, including the second `redeem()` call being
rejected as a replay.

## Running it

```bash
cd gateway
pip install -e ../policy-engine --break-system-packages
pip install -e ../audit-trail --break-system-packages
pip install -e ../credential-broker --break-system-packages
pip install -e . --break-system-packages
python examples/demo.py
python -m pytest tests/ -v
```

## Roadmap complete

All four phases now exist as independent, individually testable local
packages: `act_policy_engine` (decide), `act_audit_trail` (record,
tamper-evidently), `act_credential_broker` (limit blast radius), and
`act_gateway` (enforce all of the above even against a compromised agent
process). `sdk-python/agent_control_tower` wires 1-3 into an in-process
`ControlTower`; this package is the one that doesn't trust the agent
process at all.
