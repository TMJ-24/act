# ACT Credential Broker (Phase 3 of 4)

Third component of the **Agent Control Tower** enforcement roadmap: short-
lived, scoped credentials issued per tool call, in place of a static API key
baked into the agent process.

Roadmap: policy engine → audit trail → **credential broker (this)** →
proxy/gateway mode. Phases 1-2 answer "did we block the dangerous call?" and
"can an auditor trust the record of that?"; this phase answers "if the agent
process itself is compromised, how much can the attacker actually do with
what it's holding?" -- a static long-lived API key gives an attacker
everything the agent could ever do; a broker-issued credential gives them
only what one already-authorized tool call needed, for as long as that call
takes.

## How it works

`CredentialBroker.issue()` takes the same fields carried on an
`act_policy_engine.PolicyDecision` (`agent_id`, `tool_id`, `decision_id`,
`allowed`) as primitives -- not the object itself, so this package stays
dependency-free like `act_audit_trail` -- and refuses to mint a credential
unless `allowed` is `True`:

```python
credential = broker.issue(
    agent_id=decision.agent_id,
    tool_id=decision.tool_id,
    decision_id=decision.decision_id,
    allowed=decision.allow,
    ttl_seconds=60,
)
```

Every `Credential` is scoped to exactly one `(agent_id, tool_id)` pair,
expires after `ttl_seconds`, and -- by default -- can be redeemed exactly
once:

```python
live = broker.redeem(credential.token, agent_id=..., tool_id=...)
```

`redeem()` raises `CredentialError` for an unknown, expired, revoked,
already-used, or wrongly-scoped token -- fail-closed, matching
`act_policy_engine` and `act_audit_trail`.

## What a credential actually *is*

By default (`OpaqueTokenProvider`), the token is a random string with no
meaning outside this process -- it only proves "the policy engine allowed
this exact call, recently, and this is the first time anyone has redeemed
it." That's enough when tool execution itself is mediated by ACT (the
executor calls `redeem()` immediately before invoking the tool).

It's *not* a real AWS temporary key, Vault lease, or OAuth token. Wiring a
`SecretProvider` that mints one of those needs infra decisions this package
can't make on its own -- which tools map to which external system, role
ARNs / Vault mount paths / OAuth client IDs. See the docstring in
`act_credential_broker/provider.py` for the shape a real provider should
have.

## Running it

```bash
cd credential-broker
pip install -e . --break-system-packages   # no dependencies of its own
python examples/demo.py
python -m pytest tests/ -v
```

## Next in the roadmap

**Phase 4: proxy/gateway mode.** Instead of the agent process calling tools
directly (trusting it to actually check `PolicyDecision.allow` and use the
right credential), a network proxy in front of tool calls enforces both --
so a compromised or buggy agent can't skip the check even if it wanted to.
