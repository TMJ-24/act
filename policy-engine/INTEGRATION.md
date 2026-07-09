# Wiring the policy engine into the existing SDK

This assumes the `agent_control_tower` Python SDK from the MVP (the
`ControlTower` class in `sdk-python/agent_control_tower/tower.py` that wraps
the Anthropic client, plus the simple `Policy` dataclass with
`blocked_tools` / `max_spend_per_run_usd` / `max_spend_per_day_usd`).

That `Policy` object did ad-hoc Python checks. This package replaces it with
real policy-as-code, evaluated the same way in every environment, versioned,
and testable in isolation from the SDK.

## 1. Add the dependency

In `sdk-python/pyproject.toml`, add this package as a dependency (or vendor
it directly into the SDK repo -- either works, since it has no dependency on
the rest of the SDK).

## 2. Replace the policy check call site

Wherever `tower.py` currently does something like:

```python
# BEFORE -- ad-hoc Python checks inside ControlTower._check_policy()
if tool_name in self.policy.blocked_tools:
    blocked_by_policy = f"tool '{tool_name}' is blocked by policy"
elif self._run_spend[run_id] > self.policy.max_spend_per_run_usd:
    blocked_by_policy = "run spend cap exceeded"
# ... etc, one if/elif per rule, all living in the SDK itself
```

swap it for a call into the engine:

```python
# AFTER -- delegate the decision to Cedar, log the full reasoning
from act_policy_engine import EvalContext

decision = self.policy_engine.evaluate(
    agent_id=self.agent_name,
    tool_id=tool_name,
    context=EvalContext(
        run_spend_usd=self._run_spend[run_id],
        daily_spend_usd=self._daily_spend[today],
        consecutive_same_tool_calls=self._consecutive_calls[run_id][tool_name],
        requires_human_approval=self._needs_approval(tool_name, tool_input),
        human_approved=self._approval_status.get(run_id, False),
    ),
)
blocked_by_policy = None if decision.allow else decision.to_audit_record()["blocked_by_policy"]
```

`self.policy_engine` is a single long-lived `PolicyEngine` instance created
once at `ControlTower.__init__` time (parsing policies once per process, not
per call -- this is what keeps it fast).

## 3. Extend the TraceEvent sent to the backend

Merge `decision.to_audit_record()` into whatever dict becomes the
`TraceEvent` payload, so the dashboard's trace view can show *why* a call
was blocked (which named policy fired), not just *that* it was blocked:

```python
event_payload = {
    **asdict(trace_event),   # existing fields: run_id, tool_calls, cost, etc.
    **decision.to_audit_record(),  # new: matched_policies, decision_id, latency, etc.
}
```

This is also the seam where phase 2 (the hash-chained audit trail) attaches:
every `PolicyDecision` already carries a `decision_id` and timestamp, so it's
ready to be the thing that gets hash-chained and anchored, not just logged.

## 4. Populate the registry from the control plane, not hardcoded

In the MVP this demo hardcodes `register_agent` / `register_tool` calls. In
production, `ControlTower.__init__` should instead fetch the agent's and its
tools' current definitions from the FastAPI backend (which becomes the
control plane API) on startup, and periodically call `policy_engine.reload()`
+ re-register on a timer (e.g. every 30s) or in response to a webhook, so a
policy change made in the dashboard reaches running agents without a
redeploy.

## 5. Fail-closed all the way up

If `self.policy_engine` itself fails to construct (bad schema, corrupt
policy file on disk), `ControlTower.__init__` should refuse to start the
agent rather than falling back to "allow everything" -- mirroring the
engine's own fail-closed contract at the SDK boundary.
