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

```bash
pip install -e ../policy-engine
pip install -e ../audit-trail
pip install -e ../credential-broker
pip install -e .
python example_agent.py
```
