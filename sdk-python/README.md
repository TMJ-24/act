# Agent Control Tower Python SDK

Wraps a tool-calling agent loop with policy enforcement backed by
[`act-policy-engine`](../policy-engine), spend/loop tracking, and trace-event
emission for the control-plane backend.

Authorization decisions are made by the Cedar policies in
`../policy-engine/policies/`, evaluated through a single long-lived
`PolicyEngine` instance held by `ControlTower`. See
`../policy-engine/INTEGRATION.md` for the design rationale.

Pass `audit_log_path=...` to `ControlTower` to also append every call's
merged trace+decision payload to a hash-chained, tamper-evident log backed
by [`act-audit-trail`](../audit-trail). Call `tower.verify_audit_log()` to
check the chain hasn't been tampered with or had entries removed.

Pass `credential_broker=...` (an `act_credential_broker.CredentialBroker`)
to also issue a short-lived, single-use credential for every allowed call --
see [`act-credential-broker`](../credential-broker). `intercept_tool_call()`
returns an `InterceptResult` (truthy iff allowed) carrying that credential.

## Two modes

**Local mode** (default, shown above): `ControlTower` holds its own
`PolicyEngine`, `AuditLog`, and `CredentialBroker` in-process. Simple, but an
agent process that's compromised or just has a bug in how it calls
`ControlTower` can skip the check entirely -- the code that decides is
sitting right there in the same process.

**Gateway mode**: pass `gateway_url=...` instead of `schema_path`/
`policies_dir`/`tools`/`credential_broker`. `ControlTower` becomes a thin
HTTP client for a [`act-gateway`](../gateway) `PolicyGateway` process that
already has this agent and its tools registered -- so `intercept_tool_call()`
can only ever ask "can I call this?" over HTTP, never decide it locally.
Construction fails closed (raises `RuntimeError`) if the gateway isn't
reachable. See `example_agent_gateway_mode.py`.

```bash
pip install -e ../policy-engine
pip install -e ../audit-trail
pip install -e ../credential-broker
pip install -e .
python example_agent.py                    # local mode

pip install -e ".[dev]"                     # pulls in act-gateway too
python example_agent_gateway_mode.py        # gateway mode
```
